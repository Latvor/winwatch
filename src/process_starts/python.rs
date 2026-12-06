//! Strict static Python process-start site scanner.

mod tokenizer;

use super::rust::native_interpreter;
use super::{FORBIDDEN, NO_WINDOW, Site};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use self::tokenizer::{PyTok, tokenize_python};

fn parse_py_int(s: &str) -> Option<u32> {
    let clean = s.replace('_', "");
    if let Some(hex) = clean.strip_prefix("0x").or_else(|| clean.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else if let Some(oct) = clean.strip_prefix("0o").or_else(|| clean.strip_prefix("0O")) {
        u32::from_str_radix(oct, 8).ok()
    } else if let Some(bin) = clean.strip_prefix("0b").or_else(|| clean.strip_prefix("0B")) {
        u32::from_str_radix(bin, 2).ok()
    } else {
        clean.parse::<u32>().ok()
    }
}

fn py_flag_val(name: &str) -> Option<u32> {
    match name {
        "CREATE_NO_WINDOW" => Some(NO_WINDOW),
        "DETACHED_PROCESS" => Some(8),
        "CREATE_NEW_CONSOLE" => Some(16),
        "CREATE_NEW_PROCESS_GROUP" => Some(0x200),
        "BELOW_NORMAL_PRIORITY_CLASS" => Some(0x4000),
        "CREATE_BREAKAWAY_FROM_JOB" => Some(0x0100_0000),
        _ => None,
    }
}

const DELEGATED: &str = "CREATE_NO_WINDOW is missing or delegated; supply exact review evidence";

/// The arguments of one call, or the effective arguments of a call through
/// `functools.partial` layers, where a later layer's keywords replace earlier ones.
#[derive(Clone, Debug)]
struct PyCallArgs {
    pos: Vec<Vec<PyTok>>,
    kw: BTreeMap<String, Vec<PyTok>>,
    has_kwargs_unpack: bool,
    /// A `**` mapping is unpacked at a layer strictly later than the layer that last
    /// supplied `creationflags` by keyword, so the mapping can replace the flag. A `**`
    /// at the same layer cannot: a duplicate keyword raises `TypeError` there.
    unpack_after_flag: bool,
}

#[derive(Clone, Debug)]
struct PartialBinding {
    target_mod: String,
    target_leaf: String,
    bound: PyCallArgs,
    line: usize,
    called: bool,
}

#[derive(Default)]
struct PyBindings {
    mod_aliases: HashMap<String, String>,
    sym_aliases: HashMap<String, Vec<(String, String)>>,
    flag_bindings: HashMap<String, Option<u32>>,
    partials: HashMap<String, Vec<PartialBinding>>,
    wildcard_import: bool,
}

fn unwrap_py_parens(mut expr: &[PyTok]) -> &[PyTok] {
    while expr.len() >= 2 && expr.first().is_some_and(|t| t.is_op("(")) && expr.last().is_some_and(|t| t.is_op(")")) {
        let mut depth = 0i32;
        let mut wraps_all = true;
        for (idx, tok) in expr.iter().enumerate() {
            match tok.operator() {
                Some("(" | "[" | "{") => depth += 1,
                Some(")" | "]" | "}") => {
                    depth -= 1;
                    if depth == 0 && idx + 1 < expr.len() {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps_all {
            expr = &expr[1..expr.len() - 1];
        } else {
            break;
        }
    }
    expr
}

fn split_top_level<'a>(toks: &'a [PyTok], sep: &str) -> Vec<&'a [PyTok]> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0i32;
    for (idx, tok) in toks.iter().enumerate() {
        match tok.operator() {
            Some("(" | "[" | "{") => depth += 1,
            Some(")" | "]" | "}") => depth -= 1,
            Some(s) if depth == 0 && s == sep => {
                parts.push(&toks[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start < toks.len() || !parts.is_empty() {
        parts.push(&toks[start..]);
    }
    parts
}

fn parse_py_call_args(call_toks: &[PyTok]) -> PyCallArgs {
    let mut pos = Vec::new();
    let mut kw = BTreeMap::new();
    let mut has_kwargs_unpack = false;
    for part in split_top_level(call_toks, ",") {
        if part.is_empty() {
            continue;
        }
        if part.len() >= 2 && part[0].is_op("*") && part[1].is_op("*") {
            has_kwargs_unpack = true;
            continue;
        }
        if part.len() >= 3
            && part[0].kind == "id"
            && part[1].is_op("=")
            && !part.get(2).is_some_and(|t| t.is_op("="))
        {
            kw.insert(part[0].text.clone(), part[2..].to_vec());
        } else {
            pos.push(part.to_vec());
        }
    }
    PyCallArgs {
        pos,
        kw,
        has_kwargs_unpack,
        unpack_after_flag: false,
    }
}

/// Applies the later layer `call` over the earlier layer `bound`.
fn merge_py_call_args(bound: &PyCallArgs, call: &PyCallArgs) -> PyCallArgs {
    let mut pos = bound.pos.clone();
    pos.extend(call.pos.iter().cloned());
    let mut kw = bound.kw.clone();
    for (k, v) in &call.kw {
        kw.insert(k.clone(), v.clone());
    }
    let unpack_after_flag = if call.kw.contains_key("creationflags") {
        call.unpack_after_flag
    } else {
        bound.kw.contains_key("creationflags")
            && (bound.unpack_after_flag || call.has_kwargs_unpack)
    };
    PyCallArgs {
        pos,
        kw,
        has_kwargs_unpack: bound.has_kwargs_unpack || call.has_kwargs_unpack,
        unpack_after_flag,
    }
}

fn split_py_ternary(expr: &[PyTok]) -> Option<(&[PyTok], &[PyTok], &[PyTok])> {
    let mut depth = 0i32;
    let mut if_pos = None;
    let mut else_pos = None;
    for (idx, tok) in expr.iter().enumerate() {
        match tok.operator() {
            Some("(" | "[" | "{") => depth += 1,
            Some(")" | "]" | "}") => depth -= 1,
            None if depth == 0 && tok.kind == "id" && tok.text == "if" && if_pos.is_none() => {
                if_pos = Some(idx);
            }
            None if depth == 0 && tok.kind == "id" && tok.text == "else" && if_pos.is_some() => {
                else_pos = Some(idx);
                break;
            }
            _ => {}
        }
    }
    let (if_i, else_i) = (if_pos?, else_pos?);
    if if_i == 0 || else_i <= if_i + 1 || else_i + 1 >= expr.len() {
        return None;
    }
    Some((&expr[..if_i], &expr[if_i + 1..else_i], &expr[else_i + 1..]))
}

fn is_module_attr(toks: &[PyTok], target_mod: &str, attr: &str, bindings: &PyBindings) -> bool {
    let toks = unwrap_py_parens(toks);
    if toks.len() == 3 && toks[0].kind == "id" && toks[1].is_op(".") && toks[2].kind == "id" && toks[2].text == attr {
        let resolved = bindings
            .mod_aliases
            .get(&toks[0].text)
            .map(String::as_str)
            .unwrap_or(toks[0].text.as_str());
        return resolved == target_mod;
    }
    false
}

/// Evaluates an exact Windows platform predicate (`os.name == "nt"`, `sys.platform == "win32"`,
/// `sys.platform.startswith("win")`, and their negations) on Windows. Returns `None` for any
/// arbitrary condition.
fn eval_windows_predicate(cond: &[PyTok], bindings: &PyBindings) -> Option<bool> {
    let cond = unwrap_py_parens(cond);
    if cond.is_empty() {
        return None;
    }
    if cond[0].kind == "id" && cond[0].text == "not" {
        return eval_windows_predicate(&cond[1..], bindings).map(|b| !b);
    }
    // sys.platform.startswith("win")
    if cond.len() == 8
        && cond[0].kind == "id"
        && cond[1].is_op(".")
        && cond[2].kind == "id"
        && cond[2].text == "platform"
        && cond[3].is_op(".")
        && cond[4].kind == "id"
        && cond[4].text == "startswith"
        && cond[5].is_op("(")
        && cond[6].kind == "str"
        && cond[6].text == "win"
        && cond[7].is_op(")")
    {
        let resolved = bindings
            .mod_aliases
            .get(&cond[0].text)
            .map(String::as_str)
            .unwrap_or(cond[0].text.as_str());
        if resolved == "sys" {
            return Some(true);
        }
    }
    // Find top-level == or !=
    let mut depth = 0i32;
    let mut op_idx = None;
    let mut is_eq = true;
    for i in 0..cond.len().saturating_sub(1) {
        match cond[i].operator() {
            Some("(" | "[" | "{") => depth += 1,
            Some(")" | "]" | "}") => depth -= 1,
            Some("=") if depth == 0 && cond[i + 1].is_op("=") => {
                op_idx = Some(i);
                is_eq = true;
                break;
            }
            Some("!") if depth == 0 && cond[i + 1].is_op("=") => {
                op_idx = Some(i);
                is_eq = false;
                break;
            }
            _ => {}
        }
    }
    let idx = op_idx?;
    let lhs = unwrap_py_parens(&cond[..idx]);
    let rhs = unwrap_py_parens(&cond[idx + 2..]);
    let matches_pair = |a: &[PyTok], b: &[PyTok]| -> bool {
        (is_module_attr(a, "os", "name", bindings) && b.len() == 1 && b[0].kind == "str" && b[0].text == "nt")
            || (is_module_attr(a, "sys", "platform", bindings)
                && b.len() == 1
                && b[0].kind == "str"
                && b[0].text == "win32")
    };
    if matches_pair(lhs, rhs) || matches_pair(rhs, lhs) {
        return Some(is_eq);
    }
    None
}

fn eval_creationflags(expr: &[PyTok], bindings: &PyBindings) -> Option<u32> {
    let expr = unwrap_py_parens(expr);
    if expr.is_empty() {
        return None;
    }
    // Top-level conditional: `<then> if <cond> else <else>`
    if let Some((then_e, cond_e, else_e)) = split_py_ternary(expr) {
        if let Some(is_win) = eval_windows_predicate(cond_e, bindings) {
            return if is_win {
                eval_creationflags(then_e, bindings)
            } else {
                eval_creationflags(else_e, bindings)
            };
        }
        // Unknown condition: both branches must evaluate; propagate any forbidden flag,
        // otherwise require both branches to guarantee CREATE_NO_WINDOW via intersection.
        let t_val = eval_creationflags(then_e, bindings)?;
        let e_val = eval_creationflags(else_e, bindings)?;
        if (t_val & FORBIDDEN) != 0 {
            return Some(t_val);
        }
        if (e_val & FORBIDDEN) != 0 {
            return Some(e_val);
        }
        return Some(t_val & e_val);
    }
    // Top-level bitwise OR (`|`): every operand must evaluate cleanly.
    let or_parts = split_top_level(expr, "|");
    if or_parts.len() > 1 {
        let mut acc = 0u32;
        for part in or_parts {
            acc |= eval_creationflags(part, bindings)?;
        }
        return Some(acc);
    }
    // Single integer literal
    if expr.len() == 1 {
        if expr[0].kind == "num" {
            return parse_py_int(&expr[0].text);
        }
        // Reject string literals (`"CREATE_NO_WINDOW"`) and unknown identifiers.
        if expr[0].kind == "id" {
            if let Some(&bound) = bindings.flag_bindings.get(&expr[0].text) {
                return bound;
            }
            return None;
        }
        return None;
    }
    // `<subprocess_mod>.<FLAG>`
    if expr.len() == 3 && expr[0].kind == "id" && expr[1].is_op(".") && expr[2].kind == "id" {
        let resolved = bindings
            .mod_aliases
            .get(&expr[0].text)
            .map(String::as_str)
            .unwrap_or(expr[0].text.as_str());
        if resolved == "subprocess" {
            return py_flag_val(&expr[2].text);
        }
        return None;
    }
    // `getattr(<subprocess_mod>, "<FLAG>", <valid_int_default>)`
    if expr.len() >= 4
        && expr[0].kind == "id"
        && expr[0].text == "getattr"
        && expr[1].is_op("(")
        && expr.last().is_some_and(|t| t.is_op(")"))
    {
        let inner = &expr[2..expr.len() - 1];
        let args = split_top_level(inner, ",");
        if (args.len() == 2 || args.len() == 3)
            && args[0].len() == 1
            && args[0][0].kind == "id"
            && args[1].len() == 1
            && args[1][0].kind == "str"
        {
            let resolved = bindings
                .mod_aliases
                .get(&args[0][0].text)
                .map(String::as_str)
                .unwrap_or(args[0][0].text.as_str());
            if resolved == "subprocess" {
                if args.len() == 3 {
                    // The default is used only where subprocess lacks the flag, which no
                    // admitted Windows interpreter does, so its value is not the verdict.
                    // It must still evaluate statically: an opaque default is refused.
                    let _ = eval_creationflags(args[2], bindings)?;
                }
                return py_flag_val(&args[1][0].text);
            }
        }
    }
    // Any other operator (&, ^, +, -, unknown calls, string literals, etc.) is rejected.
    None
}

fn concat_py_strings(expr: &[PyTok]) -> Option<String> {
    let expr = unwrap_py_parens(expr);
    if expr.is_empty() {
        return None;
    }
    // Adjacent string literals (`"py" "thon"`) or `+`-concatenated literals (`"py" + "thon"`).
    let mut out = String::new();
    let mut expect_str = true;
    for tok in expr {
        if tok.kind == "str" {
            out.push_str(&tok.text);
            expect_str = false;
        } else if !expect_str && tok.is_op("+") {
            expect_str = true;
        } else {
            return None;
        }
    }
    if expect_str {
        None
    } else {
        Some(out)
    }
}

fn expr_has_bare_interpreter(expr: &[PyTok]) -> bool {
    let expr = unwrap_py_parens(expr);
    if expr.is_empty() {
        return false;
    }
    if let Some((then_e, _, else_e)) = split_py_ternary(expr) {
        return expr_has_bare_interpreter(then_e) || expr_has_bare_interpreter(else_e);
    }
    // List or tuple literal: inspect only the first element (argv[0]).
    if expr.len() >= 2
        && ((expr[0].is_op("[") && expr.last().is_some_and(|t| t.is_op("]")))
            || (expr[0].is_op("(") && expr.last().is_some_and(|t| t.is_op(")"))))
    {
        let items = split_top_level(&expr[1..expr.len() - 1], ",");
        if let Some(first) = items.first() {
            return expr_has_bare_interpreter(first);
        }
        return false;
    }
    if let Some(s) = concat_py_strings(expr) {
        return native_interpreter(&s);
    }
    false
}

fn classify_process_api(module: &str, leaf: &str) -> bool {
    let is_subproc = module == "subprocess"
        && matches!(
            leaf,
            "run" | "Popen" | "call" | "check_call" | "check_output" | "getoutput" | "getstatusoutput"
        );
    let is_os = module == "os"
        && (matches!(
            leaf,
            "system" | "popen" | "startfile" | "posix_spawn" | "posix_spawnp"
        ) || leaf.starts_with("spawn")
            || leaf.starts_with("exec"));
    let is_asyncio = matches!(module, "asyncio" | "asyncio.subprocess" | "")
        && leaf.starts_with("create_subprocess_");
    let is_mp = (module == "multiprocessing" && matches!(leaf, "Process" | "Pool" | "get_context"))
        || (matches!(module, "concurrent.futures" | "") && leaf == "ProcessPoolExecutor");
    let is_native = leaf.starts_with("CreateProcess")
        || leaf.starts_with("ShellExecute")
        || leaf.starts_with("WinExec");
    is_subproc || is_os || is_asyncio || is_mp || is_native
}

fn is_partial_callee(callee: &[PyTok], bindings: &PyBindings) -> bool {
    if callee.len() == 1 && callee[0].kind == "id" {
        if let Some(entries) = bindings.sym_aliases.get(&callee[0].text) {
            return entries.iter().any(|(m, n)| m == "functools" && n == "partial");
        }
        return false;
    }
    if callee.len() == 3 && callee[0].kind == "id" && callee[1].is_op(".") && callee[2].kind == "id" && callee[2].text == "partial" {
        let resolved = bindings
            .mod_aliases
            .get(&callee[0].text)
            .map(String::as_str)
            .unwrap_or(callee[0].text.as_str());
        return resolved == "functools";
    }
    false
}

fn resolve_direct_callable(callee: &[PyTok], bindings: &PyBindings) -> Vec<(String, String)> {
    let callee = unwrap_py_parens(callee);
    if callee.is_empty() {
        return Vec::new();
    }
    // Single identifier: check imported symbols or standalone known names
    if callee.len() == 1 && callee[0].kind == "id" {
        let name = callee[0].text.as_str();
        let mut results = Vec::new();
        if let Some(entries) = bindings.sym_aliases.get(name) {
            for (m, leaf) in entries {
                if classify_process_api(m, leaf) {
                    results.push((m.clone(), leaf.clone()));
                }
            }
        }
        if results.is_empty() && classify_process_api("", name) {
            results.push((String::new(), name.to_string()));
        }
        return results;
    }
    // Dotted chain: `a.b` or `a.b.c`
    if callee.len() >= 3
        && callee.len() % 2 == 1
        && callee.iter().enumerate().all(|(idx, t)| {
            if idx % 2 == 0 {
                t.kind == "id"
            } else {
                t.is_op(".")
            }
        })
    {
        let leaf = callee.last().unwrap().text.as_str();
        let head = callee[0].text.as_str();
        let resolved_head = bindings
            .mod_aliases
            .get(head)
            .map(String::as_str)
            .unwrap_or(head);
        let mut module = resolved_head.to_string();
        for seg in callee[2..callee.len() - 1].iter().step_by(2) {
            module.push('.');
            module.push_str(&seg.text);
        }
        if classify_process_api(&module, leaf) {
            return vec![(module, leaf.to_string())];
        }
        if let Some(entries) = bindings.sym_aliases.get(head) {
            let mut results = Vec::new();
            for (m, sym) in entries {
                let full_mod = if callee.len() == 3 {
                    format!("{m}.{sym}")
                } else {
                    let mut s = format!("{m}.{sym}");
                    for seg in callee[2..callee.len() - 1].iter().step_by(2) {
                        s.push('.');
                        s.push_str(&seg.text);
                    }
                    s
                };
                if classify_process_api(&full_mod, leaf) {
                    results.push((full_mod, leaf.to_string()));
                }
            }
            return results;
        }
    }
    Vec::new()
}

fn evaluate_python_site(
    line: usize,
    module: &str,
    leaf: &str,
    args: &PyCallArgs,
    bindings: &PyBindings,
) -> Site {
    let target = if module.is_empty() {
        leaf.to_string()
    } else {
        format!("{module}.{leaf}")
    };
    let flag_val = if let Some(expr) = args.kw.get("creationflags") {
        eval_creationflags(expr, bindings)
    } else {
        None
    };
    let mut bare = false;
    if let Some(first) = args.pos.first()
        && expr_has_bare_interpreter(first)
    {
        bare = true;
    }
    if module == "os"
        && leaf.starts_with("spawn")
        && let Some(second) = args.pos.get(1)
        && expr_has_bare_interpreter(second)
    {
        bare = true;
    }
    for kw_name in ["args", "executable", "file", "path", "cmd", "program"] {
        if let Some(val) = args.kw.get(kw_name)
            && expr_has_bare_interpreter(val)
        {
            bare = true;
        }
    }
    let is_os = module == "os";
    let is_subproc = module == "subprocess";
    let mut why = match flag_val {
        Some(v) if (v & FORBIDDEN) != 0 => {
            Some("DETACHED_PROCESS/CREATE_NEW_CONSOLE defeats windowless launch".to_string())
        }
        Some(v) if (v & NO_WINDOW) != 0 => None,
        _ => Some(DELEGATED.to_string()),
    };
    if is_os || (is_subproc && matches!(leaf, "getoutput" | "getstatusoutput")) {
        why = Some(
            "process API has no creationflags parameter; use subprocess with explicit flags"
                .to_string(),
        );
    }
    if bindings.wildcard_import && why.is_none() {
        why = Some(
            "wildcard imports can replace process bindings; supply exact review evidence"
                .to_string(),
        );
    }
    if bare {
        why = Some(
            "bare Python selector: use sys.executable or an explicitly configured interpreter path"
                .to_string(),
        );
    }
    // A clean flag that a later `**` mapping can replace is delegated to that mapping.
    if why.is_none() && args.unpack_after_flag {
        why = Some(DELEGATED.to_string());
    }
    Site {
        line,
        kind: target,
        problem: why,
        interpreter: bare,
    }
}

fn find_matching_paren(toks: &[PyTok], open_idx: usize) -> Option<usize> {
    if !toks.get(open_idx).is_some_and(|t| t.is_op("(")) {
        return None;
    }
    let mut depth = 0i32;
    for (idx, tok) in toks.iter().enumerate().skip(open_idx) {
        match tok.operator() {
            Some("(" | "[" | "{") => depth += 1,
            Some(")" | "]" | "}") => {
                depth -= 1;
                if depth == 0 && tok.is_op(")") {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

fn record_module_imports(items: &[PyTok], bindings: &mut PyBindings) {
    for part in split_top_level(items, ",") {
        if part.is_empty() {
            continue;
        }
        let as_pos = part.iter().position(|t| t.kind == "id" && t.text == "as");
        let mod_toks = match as_pos {
            Some(p) => &part[..p],
            None => part,
        };
        let mod_name: String = mod_toks.iter().map(|t| t.text.as_str()).collect();
        if mod_name.is_empty() {
            continue;
        }
        if let Some(p) = as_pos {
            if let Some(alias) = part.get(p + 1).filter(|t| t.kind == "id") {
                bindings.mod_aliases.insert(alias.text.clone(), mod_name);
            }
        } else if let Some(first_seg) = mod_toks.first().filter(|t| t.kind == "id") {
            bindings
                .mod_aliases
                .insert(first_seg.text.clone(), first_seg.text.clone());
        }
    }
}

fn record_symbol_imports(stmt: &[PyTok], bindings: &mut PyBindings, out: &mut BTreeSet<Site>) {
    let Some(imp_pos) = stmt.iter().position(|t| t.kind == "id" && t.text == "import") else {
        return;
    };
    let module: String = stmt[1..imp_pos].iter().map(|t| t.text.as_str()).collect();
    let rest = unwrap_py_parens(&stmt[imp_pos + 1..]);
    if rest.first().is_some_and(|t| t.is_op("*")) {
        bindings.wildcard_import = true;
        if matches!(
            module.as_str(),
            "subprocess" | "os" | "asyncio" | "asyncio.subprocess"
        ) {
            out.insert(Site {
                line: stmt[0].line,
                kind: "wildcard process API".into(),
                problem: Some("import the process API explicitly".into()),
                interpreter: false,
            });
        }
        return;
    }
    for part in split_top_level(rest, ",") {
        if part.is_empty() {
            continue;
        }
        if part[0].kind != "id" {
            continue;
        }
        let name = part[0].text.clone();
        let alias = if part.len() >= 3 && part[1].kind == "id" && part[1].text == "as" && part[2].kind == "id" {
            part[2].text.clone()
        } else {
            name.clone()
        };
        bindings
            .sym_aliases
            .entry(alias.clone())
            .or_default()
            .push((module.clone(), name.clone()));
        if module == "subprocess"
            && let Some(v) = py_flag_val(&name)
        {
            bindings
                .flag_bindings
                .entry(alias)
                .and_modify(|slot| {
                    if *slot != Some(v) {
                        *slot = None;
                    }
                })
                .or_insert(Some(v));
        }
    }
}

fn bind_py_assignment(stmt: &[PyTok], bindings: &mut PyBindings) {
    let lhs = stmt[0].text.clone();
    let rhs = unwrap_py_parens(&stmt[2..]);
    // Check `lhs = partial(target, ...)`
    if let Some(open_rel) = rhs.iter().position(|t| t.is_op("("))
        && find_matching_paren(rhs, open_rel) == Some(rhs.len() - 1)
    {
        let callee = &rhs[..open_rel];
        if is_partial_callee(callee, bindings) {
            let p_args = parse_py_call_args(&rhs[open_rel + 1..rhs.len() - 1]);
            if let Some(first_pos) = p_args.pos.first() {
                let bound = PyCallArgs {
                    pos: p_args.pos[1..].to_vec(),
                    kw: p_args.kw.clone(),
                    has_kwargs_unpack: p_args.has_kwargs_unpack,
                    unpack_after_flag: p_args.unpack_after_flag,
                };
                let mut targets: Vec<(String, String, PyCallArgs)> = Vec::new();
                for (m, leaf) in resolve_direct_callable(first_pos, bindings) {
                    targets.push((m, leaf, bound.clone()));
                }
                if first_pos.len() == 1
                    && first_pos[0].kind == "id"
                    && let Some(existing) = bindings.partials.get(&first_pos[0].text)
                {
                    for prev in existing {
                        targets.push((
                            prev.target_mod.clone(),
                            prev.target_leaf.clone(),
                            merge_py_call_args(&prev.bound, &bound),
                        ));
                    }
                }
                if !targets.is_empty() {
                    let entry = bindings.partials.entry(lhs.clone()).or_default();
                    for (m, leaf, merged_bound) in targets {
                        entry.push(PartialBinding {
                            target_mod: m,
                            target_leaf: leaf,
                            bound: merged_bound,
                            line: stmt[0].line,
                            called: false,
                        });
                    }
                    bindings.flag_bindings.insert(lhs, None);
                    return;
                }
            }
        }
    }
    // Check direct callable alias: `lhs = subprocess.run` or `lhs = prev_partial`
    let direct = resolve_direct_callable(rhs, bindings);
    if !direct.is_empty() {
        let entry = bindings.partials.entry(lhs.clone()).or_default();
        for (m, leaf) in direct {
            entry.push(PartialBinding {
                target_mod: m,
                target_leaf: leaf,
                bound: PyCallArgs {
                    pos: Vec::new(),
                    kw: BTreeMap::new(),
                    has_kwargs_unpack: false,
                    unpack_after_flag: false,
                },
                line: stmt[0].line,
                called: false,
            });
        }
        bindings.flag_bindings.insert(lhs, None);
        return;
    }
    if rhs.len() == 1
        && rhs[0].kind == "id"
        && let Some(existing) = bindings.partials.get(&rhs[0].text).cloned()
    {
        let entry = bindings.partials.entry(lhs.clone()).or_default();
        for prev in existing {
            entry.push(PartialBinding {
                line: stmt[0].line,
                called: false,
                ..prev
            });
        }
        bindings.flag_bindings.insert(lhs, None);
        return;
    }
    // Otherwise treat as constant binding or rebind invalidation.
    let val = eval_creationflags(rhs, bindings);
    bindings
        .flag_bindings
        .entry(lhs)
        .and_modify(|slot| {
            if *slot != val {
                *slot = None;
            }
        })
        .or_insert(val);
}

fn process_py_statement(stmt: &[PyTok], bindings: &mut PyBindings, out: &mut BTreeSet<Site>) {
    if stmt.is_empty() {
        return;
    }
    // Strip single-line compound prefix like `if cond:` so `if cond: import subprocess as sp` is parsed.
    let mut depth = 0i32;
    for (idx, tok) in stmt.iter().enumerate() {
        match tok.operator() {
            Some("(" | "[" | "{") => depth += 1,
            Some(")" | "]" | "}") => depth -= 1,
            Some(":") if depth == 0 && idx + 1 < stmt.len() => {
                if stmt[0].kind == "id" && matches!(
                    stmt[0].text.as_str(),
                    "if" | "elif" | "else" | "try" | "except" | "finally" | "with" | "for" | "while" | "def" | "class"
                ) {
                    process_py_statement(&stmt[idx + 1..], bindings, out);
                    return;
                }
            }
            _ => {}
        }
    }
    if stmt[0].kind == "id" && stmt[0].text == "import" {
        record_module_imports(&stmt[1..], bindings);
        return;
    }
    if stmt[0].kind == "id" && stmt[0].text == "from" {
        record_symbol_imports(stmt, bindings, out);
        return;
    }
    // Simple assignment.
    if stmt.len() >= 3
        && stmt[0].kind == "id"
        && stmt[1].is_op("=")
        && !stmt[2].is_op("=")
    {
        bind_py_assignment(stmt, bindings);
    }
}

pub fn python_sites(text: &str) -> Result<Vec<Site>, String> {
    let source = tokenize_python(text)?;
    let toks = &source.statements;
    let mut out = BTreeSet::new();
    let mut bindings = PyBindings::default();

    // Pass 1: collect imports, aliases, constant flag bindings, and functools.partial bindings.
    let mut stmt_start = 0usize;
    for idx in 0..toks.len() {
        if toks[idx].kind == "nl" || toks[idx].is_op(";") {
            process_py_statement(&toks[stmt_start..idx], &mut bindings, &mut out);
            stmt_start = idx + 1;
        }
    }
    if stmt_start < toks.len() {
        process_py_statement(&toks[stmt_start..], &mut bindings, &mut out);
    }

    // Replacement fields share import and callable bindings but are separate expressions.
    scan_calls(toks, &mut bindings, &mut out)?;
    for field in &source.fields {
        scan_calls(field, &mut bindings, &mut out)?;
    }

    // Pass 3: inspect any partial binding that was never called locally.
    for list in bindings.partials.values() {
        for binding in list {
            if !binding.called {
                out.insert(evaluate_python_site(
                    binding.line,
                    &binding.target_mod,
                    &binding.target_leaf,
                    &binding.bound,
                    &bindings,
                ));
            }
        }
    }

    Ok(out.into_iter().collect())
}

fn scan_calls(toks: &[PyTok], bindings: &mut PyBindings, out: &mut BTreeSet<Site>) -> Result<(), String> {
    for i in 0..toks.len() {
        if !toks[i].is_op("(") {
            continue;
        }
        let close_idx = find_matching_paren(toks, i).ok_or("unclosed Python call delimiter")?;
        if i == 0 {
            continue;
        }
        let call_args = parse_py_call_args(&toks[i + 1..close_idx]);

        // Case A: immediate invocation of partial: `partial(target, ...)(call_args...)`
        if toks[i - 1].is_op(")") {
            // Walk back to matching '(' of the preceding call
            let mut depth = 0i32;
            let mut prev_open = None;
            for j in (0..i).rev() {
                match toks[j].operator() {
                    Some(")" | "]" | "}") => depth += 1,
                    Some("(" | "[" | "{") => {
                        depth -= 1;
                        if depth == 0 && toks[j].is_op("(") {
                            prev_open = Some(j);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(po) = prev_open {
                let mut callee_start = po;
                while callee_start > 0 {
                    let prev = &toks[callee_start - 1];
                    if prev.kind == "id" || prev.is_op(".") {
                        callee_start -= 1;
                    } else {
                        break;
                    }
                }
                if is_partial_callee(&toks[callee_start..po], bindings) {
                    let p_args = parse_py_call_args(&toks[po + 1..i - 1]);
                    if let Some(first_pos) = p_args.pos.first() {
                        let bound = PyCallArgs {
                            pos: p_args.pos[1..].to_vec(),
                            kw: p_args.kw.clone(),
                            has_kwargs_unpack: p_args.has_kwargs_unpack,
                            unpack_after_flag: p_args.unpack_after_flag,
                        };
                        let effective = merge_py_call_args(&bound, &call_args);
                        for (m, leaf) in resolve_direct_callable(first_pos, bindings) {
                            out.insert(evaluate_python_site(
                                toks[i].line,
                                &m,
                                &leaf,
                                &effective,
                                bindings,
                            ));
                        }
                        // A partial over a local partial adds a row only for a clean flag that a
                        // later `**` can replace; the local binding keeps its own row otherwise.
                        if first_pos.len() == 1
                            && first_pos[0].kind == "id"
                            && let Some(existing) = bindings.partials.get(&first_pos[0].text)
                        {
                            for prev in existing {
                                let layered = merge_py_call_args(
                                    &merge_py_call_args(&prev.bound, &bound),
                                    &call_args,
                                );
                                if !layered.unpack_after_flag {
                                    continue;
                                }
                                let site = |args: &PyCallArgs| {
                                    evaluate_python_site(
                                        toks[i].line,
                                        &prev.target_mod,
                                        &prev.target_leaf,
                                        args,
                                        bindings,
                                    )
                                };
                                let without_unpack = PyCallArgs {
                                    unpack_after_flag: false,
                                    ..layered.clone()
                                };
                                if site(&without_unpack).problem.is_none() {
                                    out.insert(site(&layered));
                                }
                            }
                        }
                    }
                }
            }
            continue;
        }

        if toks[i - 1].kind != "id" {
            continue;
        }
        // Collect dotted callee ending at `i - 1`
        let mut callee_start = i - 1;
        while callee_start >= 2
            && toks[callee_start - 1].is_op(".")
            && toks[callee_start - 2].kind == "id"
        {
            callee_start -= 2;
        }
        let callee = &toks[callee_start..i];

        // Case B: call through a local partial or callable alias
        if callee.len() == 1 && bindings.partials.contains_key(&callee[0].text) {
            let mut resolved_partials = Vec::new();
            if let Some(list) = bindings.partials.get_mut(&callee[0].text) {
                for binding in list.iter_mut() {
                    binding.called = true;
                    resolved_partials.push((
                        binding.target_mod.clone(),
                        binding.target_leaf.clone(),
                        merge_py_call_args(&binding.bound, &call_args),
                    ));
                }
            }
            for (m, leaf, effective) in resolved_partials {
                out.insert(evaluate_python_site(
                    toks[i - 1].line,
                    &m,
                    &leaf,
                    &effective,
                    bindings,
                ));
            }
            continue;
        }

        // Case C: direct or aliased process API call
        let targets = resolve_direct_callable(callee, bindings);
        for (m, leaf) in targets {
            out.insert(evaluate_python_site(
                toks[i - 1].line,
                &m,
                &leaf,
                &call_args,
                bindings,
            ));
        }
    }

    Ok(())
}
