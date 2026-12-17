//! Bounded JSON reader. No dependencies, duplicate keys and nonfinite numbers rejected.
use std::collections::BTreeMap;
use std::fmt::Write as _;
#[derive(Clone, Debug, PartialEq)]
pub enum J {
    Null,
    Bool(bool),
    Num(f64),
    /// Exact unsigned identity, selected explicitly by the decoder or constructor.
    U64(u64),
    /// Exact signed emission retained for existing storage consumers.
    Int(i64),
    /// Exact integer token from a complete decoder; zero normalization is opt-in.
    Integer(IntegerToken),
    Str(String),
    Arr(Vec<J>),
    Obj(BTreeMap<String, J>),
}
/// An integer token validated by the incumbent grammar, with no machine-word or
/// floating-point conversion. Its contents cannot be constructed unchecked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntegerToken(String);
impl IntegerToken {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum JsonMode {
    Legacy,
    Complete,
    NormalizedComplete,
}
impl JsonMode {
    fn integer_token(self, token: &str) -> &str {
        if self == Self::NormalizedComplete && token == "-0" {
            "0"
        } else {
            token
        }
    }
}
impl J {
    /// Identity accessor: a caller-created float cannot attest an unsafe integer.
    /// Generic `number()` deliberately retains its earlier numeric contract.
    pub fn exact_u64(&self) -> Result<u64, String> {
        if let J::Num(n) = self
            && *n >= 9_007_199_254_740_992.0
        {
            return Err("integer identity requires exact representation".into());
        }
        self.number()
    }
    pub fn get(&self, k: &str) -> &J {
        if let J::Obj(m) = self {
            m.get(k).unwrap_or(&J::Null)
        } else {
            &J::Null
        }
    }
    pub fn s(&self) -> Result<&str, String> {
        if let J::Str(v) = self {
            Ok(v)
        } else {
            Err("expected string".into())
        }
    }
    pub fn a(&self) -> Result<&Vec<J>, String> {
        if let J::Arr(v) = self {
            Ok(v)
        } else {
            Err("expected array".into())
        }
    }
    pub fn o(&self) -> Result<&BTreeMap<String, J>, String> {
        if let J::Obj(v) = self {
            Ok(v)
        } else {
            Err("expected object".into())
        }
    }
    pub fn number(&self) -> Result<u64, String> {
        match self {
            J::U64(n) => return Ok(*n),
            J::Int(n) => {
                return u64::try_from(*n).map_err(|_| "expected nonnegative integer".into());
            }
            J::Integer(token) => return exact_unsigned(token.as_str()),
            _ => {}
        }
        if let J::Num(n) = self
            && *n >= 0.0
            && n.fract() == 0.0
            && *n < u64::MAX as f64
        {
            return Ok(*n as u64);
        }
        Err("expected nonnegative integer".into())
    }
    pub fn dump(&self) -> String {
        let mut out = String::new();
        self.append_json(&mut out, JsonMode::Legacy);
        out
    }
    /// Encode for complete decoding: integer lexemes remain exact and every
    /// finite float keeps a decimal/exponent marker, including negative zero.
    /// Constructed nonfinite values, excessive depth and oversized output refuse.
    pub fn dump_complete(&self) -> Result<String, String> {
        self.dump_checked(JsonMode::Complete)
    }
    /// Complete encoding with integer `-0` emitted as `0`, including inside
    /// assembled lexical values. Finite floats retain their kind and sign bits.
    /// This does not mutate the value or change `dump`/`dump_complete` behavior.
    pub fn dump_normalized_complete(&self) -> Result<String, String> {
        self.dump_checked(JsonMode::NormalizedComplete)
    }
    fn dump_checked(&self, mode: JsonMode) -> Result<String, String> {
        self.validate_complete(0)?;
        let mut out = String::new();
        self.append_json(&mut out, mode);
        if out.len() > 8 * 1024 * 1024 {
            return Err("JSON too large".into());
        }
        Ok(out)
    }
    fn validate_complete(&self, depth: usize) -> Result<(), String> {
        if depth > 64 {
            return Err("JSON nesting too deep".into());
        }
        match self {
            J::Num(n) if !n.is_finite() => return Err("nonfinite number".into()),
            J::Arr(values) => {
                for value in values {
                    value.validate_complete(depth + 1)?;
                }
            }
            J::Obj(values) => {
                for value in values.values() {
                    value.validate_complete(depth + 1)?;
                }
            }
            _ => (),
        }
        Ok(())
    }
    fn append_json(&self, out: &mut String, mode: JsonMode) {
        match self {
            J::Null => out.push_str("null"),
            J::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            J::Num(n) => {
                let start = out.len();
                write!(out, "{n}").expect("writing to String cannot fail");
                if mode != JsonMode::Legacy && !out[start..].contains(['.', 'e', 'E']) {
                    out.push_str(".0");
                }
            }
            J::U64(n) => write!(out, "{n}").expect("writing to String cannot fail"),
            J::Int(n) => write!(out, "{n}").expect("writing to String cannot fail"),
            J::Integer(n) => out.push_str(mode.integer_token(n.as_str())),
            J::Str(s) => quote_into(s, out),
            J::Arr(a) => {
                out.push('[');
                for (i, value) in a.iter().enumerate() {
                    if i != 0 {
                        out.push(',');
                    }
                    value.append_json(out, mode);
                }
                out.push(']');
            }
            J::Obj(o) => {
                out.push('{');
                for (i, (key, value)) in o.iter().enumerate() {
                    if i != 0 {
                        out.push(',');
                    }
                    quote_into(key, out);
                    out.push(':');
                    value.append_json(out, mode);
                }
                out.push('}');
            }
        }
    }
}
pub fn obj(p: Vec<(&str, J)>) -> J {
    J::Obj(p.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}
pub fn s(v: impl Into<String>) -> J {
    J::Str(v.into())
}
pub fn n(v: u64) -> J {
    J::Num(v as f64)
}
/// Exact unsigned identity emission; small values retain existing structural equality.
pub fn u(v: u64) -> J {
    if v < 9_007_199_254_740_992 {
        n(v)
    } else {
        J::U64(v)
    }
}
// Called only after the existing JSON grammar has validated the complete token.
// Decimal/exponent spellings keep their mathematical value, without float rounding.
fn exact_unsigned(token: &str) -> Result<u64, String> {
    let bad = || "expected exact nonnegative u64 integer".to_string();
    let negative = token.starts_with('-');
    let unsigned = token.strip_prefix('-').unwrap_or(token);
    let (mantissa, exponent) = unsigned.split_once(['e', 'E']).unwrap_or((unsigned, "0"));
    // Saturation is sufficient: no token can exceed the existing 8 MiB bound.
    let exponent = exponent.parse::<i64>().unwrap_or_else(|_| {
        if exponent.starts_with('-') {
            i64::MIN
        } else {
            i64::MAX
        }
    });
    let fraction = mantissa.split_once('.').map_or(0, |(_, f)| f.len());
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return Ok(0);
    }
    if negative {
        return Err(bad());
    }
    let scale = exponent.saturating_sub(fraction as i64);
    let significant = if scale < 0 {
        let remove = usize::try_from(scale.unsigned_abs()).map_err(|_| bad())?;
        if remove >= digits.len() || !digits[digits.len() - remove..].bytes().all(|b| b == b'0') {
            return Err(bad());
        }
        &digits[..digits.len() - remove]
    } else {
        digits
    };
    let zeros = usize::try_from(scale.max(0)).map_err(|_| bad())?;
    if significant.len().saturating_add(zeros) > 20 {
        return Err(bad());
    }
    let mut value = significant.parse::<u64>().map_err(|_| bad())?;
    for _ in 0..zeros {
        value = value.checked_mul(10).ok_or_else(bad)?;
    }
    Ok(value)
}
fn quote_into(s: &str, o: &mut String) {
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c < ' ' => {
                write!(o, "\\u{:04x}", c as u32).expect("writing to String cannot fail")
            }
            c => o.push(c),
        }
    }
    o.push('"');
}
pub fn parse(s: &str) -> Result<J, String> {
    parse_with_u64_members(s, &[])
}
/// Decode the entire value with exact arbitrary integer lexemes. Fractional and
/// exponent tokens retain finite f64 semantics. The same grammar, duplicate-key,
/// Unicode, depth64 and 8 MiB admission rules apply. This is an explicit opt-in;
/// legacy decoders and schema-selected u64 conversion keep their old behavior.
pub fn parse_complete(s: &str) -> Result<J, String> {
    parse_mode(s, &[], false, None, JsonMode::Complete)
}
/// Decode a complete value, normalizing integer `-0` to integer `0` at every
/// depth. All other integer tokens remain exact; decimal/exponent tokens retain
/// finite f64 kind and bits, including `0.0` versus `-0.0`. Uses the incumbent
/// grammar and admission bounds; lexical `parse_complete` remains unchanged.
pub fn parse_normalized_complete(s: &str) -> Result<J, String> {
    parse_mode(s, &[], false, None, JsonMode::NormalizedComplete)
}
/// Decode one exact unsigned numeric identity through the same bounded parser.
pub fn parse_u64(s: &str) -> Result<u64, String> {
    parse_selected(s, &[], true)?.exact_u64()
}
/// A decoded object key or array position in a JSON document.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PathElement {
    Key(String),
    Index(usize),
}
/// Decode numeric identities only at caller-selected document positions.
/// The caller owns the document schema; this reader owns grammar and exact
/// conversion. Keys are decoded before selection. Unselected numbers retain
/// the generic floating-point contract, including inside opaque objects.
pub fn parse_with_u64_at(s: &str, select: &dyn Fn(&[PathElement]) -> bool) -> Result<J, String> {
    parse_selected_at(s, &[], false, Some(select))
}
/// Decode selected object-member numeric values as exact mathematical u64s.
/// Other members keep the generic f64 contract. Strings/null are left to the caller.
/// Selection applies by decoded member name at every object depth, not array position.
pub fn parse_with_u64_members(s: &str, members: &[&str]) -> Result<J, String> {
    parse_selected(s, members, false)
}
fn parse_selected(s: &str, members: &[&str], exact: bool) -> Result<J, String> {
    parse_selected_at(s, members, exact, None)
}
type Selection<'a> = Option<&'a dyn Fn(&[PathElement]) -> bool>;
fn parse_selected_at(
    s: &str,
    members: &[&str],
    exact: bool,
    select: Selection<'_>,
) -> Result<J, String> {
    parse_mode(s, members, exact, select, JsonMode::Legacy)
}
fn parse_mode(
    s: &str,
    members: &[&str],
    exact: bool,
    select: Selection<'_>,
    mode: JsonMode,
) -> Result<J, String> {
    if s.len() > 8 * 1024 * 1024 {
        return Err("JSON too large".into());
    }
    let mut p = P {
        c: s,
        i: 0,
        members,
        select,
        path: Vec::new(),
        mode,
    };
    let v = p.v(0, exact)?;
    p.ws();
    if p.i != p.c.len() {
        return Err("trailing JSON".into());
    }
    Ok(v)
}
struct P<'a> {
    c: &'a str,
    i: usize,
    members: &'a [&'a str],
    select: Selection<'a>,
    path: Vec<PathElement>,
    mode: JsonMode,
}
impl P<'_> {
    fn peek(&self) -> Option<u8> {
        self.c.as_bytes().get(self.i).copied()
    }
    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\r' | b'\n' | b'\t')) {
            self.i += 1
        }
    }
    fn take(&mut self) -> Result<char, String> {
        // ASCII syntax advances by one byte; string/escape content advances by
        // a complete scalar. Every cursor position therefore stays UTF-8 aligned.
        let c = self.c[self.i..].chars().next().ok_or("unexpected end")?;
        self.i += c.len_utf8();
        Ok(c)
    }
    fn expect(&mut self, c: char) -> Result<(), String> {
        if self.take()? == c {
            Ok(())
        } else {
            Err("unexpected JSON character".into())
        }
    }
    fn hex(&mut self) -> Result<u32, String> {
        let mut n = 0;
        for _ in 0..4 {
            n = n * 16 + self.take()?.to_digit(16).ok_or("bad unicode")?
        }
        Ok(n)
    }
    fn string(&mut self) -> Result<String, String> {
        self.expect('"')?;
        let mut s = String::new();
        loop {
            match self.take()? {
                '"' => return Ok(s),
                '\\' => match self.take()? {
                    '"' => s.push('"'),
                    '\\' => s.push('\\'),
                    '/' => s.push('/'),
                    'b' => s.push('\u{8}'),
                    'f' => s.push('\u{c}'),
                    'n' => s.push('\n'),
                    'r' => s.push('\r'),
                    't' => s.push('\t'),
                    'u' => {
                        let mut n = self.hex()?;
                        if (0xd800..=0xdbff).contains(&n) {
                            self.expect('\\')?;
                            self.expect('u')?;
                            let lo = self.hex()?;
                            if !(0xdc00..=0xdfff).contains(&lo) {
                                return Err("bad surrogate".into());
                            }
                            n = 0x10000 + ((n - 0xd800) << 10) + (lo - 0xdc00);
                        }
                        s.push(char::from_u32(n).ok_or("bad unicode scalar")?)
                    }
                    _ => return Err("bad escape".into()),
                },
                c if c < ' ' => return Err("control in string".into()),
                c => s.push(c),
            }
        }
    }
    fn v(&mut self, d: usize, exact: bool) -> Result<J, String> {
        if d > 64 {
            return Err("JSON nesting too deep".into());
        }
        self.ws();
        match self.peek().ok_or("empty JSON")? {
            b'"' => Ok(J::Str(self.string()?)),
            b'{' => {
                self.i += 1;
                self.ws();
                let mut m = BTreeMap::new();
                if self.peek() == Some(b'}') {
                    self.i += 1;
                    return Ok(J::Obj(m));
                }
                loop {
                    self.ws();
                    let k = self.string()?;
                    self.ws();
                    self.expect(':')?;
                    if self.select.is_some() {
                        self.path.push(PathElement::Key(k.clone()));
                    }
                    let v = self.v(d + 1, self.members.contains(&k.as_str()))?;
                    if self.select.is_some() {
                        self.path.pop();
                    }
                    if m.insert(k, v).is_some() {
                        return Err("duplicate key".into());
                    }
                    self.ws();
                    match self.take()? {
                        '}' => return Ok(J::Obj(m)),
                        ',' => (),
                        _ => return Err("bad object".into()),
                    }
                }
            }
            b'[' => {
                self.i += 1;
                self.ws();
                let mut a = Vec::new();
                if self.peek() == Some(b']') {
                    self.i += 1;
                    return Ok(J::Arr(a));
                }
                loop {
                    if self.select.is_some() {
                        self.path.push(PathElement::Index(a.len()));
                    }
                    a.push(self.v(d + 1, false)?);
                    if self.select.is_some() {
                        self.path.pop();
                    }
                    self.ws();
                    match self.take()? {
                        ']' => return Ok(J::Arr(a)),
                        ',' => (),
                        _ => return Err("bad array".into()),
                    }
                }
            }
            b't' | b'f' | b'n' => {
                for (word, val) in [
                    ("true", J::Bool(true)),
                    ("false", J::Bool(false)),
                    ("null", J::Null),
                ] {
                    if self.c[self.i..].starts_with(word) {
                        self.i += word.len();
                        return Ok(val);
                    }
                }
                Err("bad literal".into())
            }
            _ => self.num(exact),
        }
    }
    fn num(&mut self, exact: bool) -> Result<J, String> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1
        }
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                self.i += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.i += 1
                }
            }
            _ => return Err("bad number".into()),
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            let i = self.i;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1
            }
            if i == self.i {
                return Err("bad fraction".into());
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1
            }
            let i = self.i;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1
            }
            if i == self.i {
                return Err("bad exponent".into());
            }
        }
        let token = &self.c[start..self.i];
        if self.mode != JsonMode::Legacy && !token.contains(['.', 'e', 'E']) {
            return Ok(J::Integer(IntegerToken(
                self.mode.integer_token(token).to_string(),
            )));
        }
        let n: f64 = token.parse().map_err(|_| "bad number")?;
        if !n.is_finite() {
            return Err("nonfinite number".into());
        }
        if exact || self.select.is_some_and(|select| select(&self.path)) {
            return exact_unsigned(&self.c[start..self.i]).map(u);
        }
        Ok(J::Num(n))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn document_positions_preserve_opaque_neighbors_and_decoded_keys() {
        let text = r#"{"typed":[{"source_\u006frder":9007199254740993}],"opaque":{"source_order":1.5},"other":9007199254740993}"#;
        let wanted = vec![
            PathElement::Key("typed".into()),
            PathElement::Index(0),
            PathElement::Key("source_order".into()),
        ];
        let value = parse_with_u64_at(text, &|path| path == wanted).unwrap();
        assert_eq!(
            value.get("typed").a().unwrap()[0]
                .get("source_order")
                .exact_u64()
                .unwrap(),
            9_007_199_254_740_993
        );
        assert_eq!(value.get("opaque").get("source_order"), &J::Num(1.5));
        assert_eq!(value.get("other"), &J::Num(9_007_199_254_740_992.0));
        assert!(
            parse_with_u64_at(text, &|path| path
                == [
                    PathElement::Key("opaque".into()),
                    PathElement::Key("source_order".into())
                ])
            .is_err()
        );
        assert_eq!(
            parse_with_u64_at(text, &|_| false).unwrap(),
            parse(text).unwrap()
        );
        assert_eq!(
            parse_with_u64_at("9007199254740993", &|p| p.is_empty())
                .unwrap()
                .exact_u64()
                .unwrap(),
            9_007_199_254_740_993
        );
    }
    fn identity(token: &str) -> Result<J, String> {
        parse_with_u64_members(&format!("{{\"source_order\":{token}}}"), &["source_order"])
            .map(|v| v.get("source_order").clone())
    }
    #[test]
    fn selected_integer_identity_and_lexical_neighbors() {
        for (token, expected) in [
            ("9007199254740992", 9_007_199_254_740_992),
            ("9007199254740993", 9_007_199_254_740_993),
            ("9007199254740993.0", 9_007_199_254_740_993),
            ("90071992547409930e-1", 9_007_199_254_740_993),
            ("9.007199254740993e15", 9_007_199_254_740_993),
            ("18446744073709551615", u64::MAX),
            ("184467440737095516150e-1", u64::MAX),
            ("1.00e2", 100),
            ("-0.0", 0),
            ("0e999999999999999999999", 0),
        ] {
            let v = identity(token).unwrap();
            assert_eq!(v.exact_u64().unwrap(), expected, "{token}");
            assert_eq!(identity(&v.dump()).unwrap().exact_u64().unwrap(), expected);
        }
        assert_ne!(
            identity("9007199254740992").unwrap(),
            identity("9007199254740993").unwrap()
        );
        for token in [
            "1.00000000000000001",
            "9007199254740992.5",
            "1e-999999999999999999999",
            "-1",
            "18446744073709551616",
            "1e999",
            "01",
            "1.",
            "1e",
        ] {
            assert!(identity(token).is_err(), "{token}");
        }
    }
    #[test]
    fn generic_numeric_contract_and_member_selection_remain_scoped() {
        assert_eq!(
            parse("9007199254740992").unwrap(),
            parse("9007199254740993").unwrap()
        );
        assert_eq!(parse("1.00000000000000001").unwrap().number().unwrap(), 1);
        assert_eq!(n(u64::MAX), J::Num(u64::MAX as f64));
        assert!(J::Num(9_007_199_254_740_992.0).exact_u64().is_err());
        assert_eq!(J::Int(7).number().unwrap(), 7);
        assert!(J::Int(-1).number().is_err());
        let v = parse_with_u64_members(r#"{"other":9007199254740993,"a":[9007199254740993,{"source_\u006frder":9007199254740993}],"text":"source_order:9007199254740993"}"#, &["source_order"]).unwrap();
        assert_eq!(v.get("other"), &J::Num(9_007_199_254_740_992.0));
        assert_eq!(v.get("a").a().unwrap()[0], J::Num(9_007_199_254_740_992.0));
        assert_eq!(
            v.get("a").a().unwrap()[1]
                .get("source_order")
                .exact_u64()
                .unwrap(),
            9_007_199_254_740_993
        );
        for token in ["null", "true", "\"7\"", "{}", "[]"] {
            assert!(identity(token).is_ok());
            assert!(identity(token).unwrap().exact_u64().is_err());
        }
        assert!(
            parse_with_u64_members(
                r#"{"source_order":1,"source_\u006frder":2}"#,
                &["source_order"]
            )
            .is_err()
        );
    }
    #[test]
    fn unicode_and_roundtrip() {
        let j = parse(r#"{"x":"\ud83d\ude00","a":[true,null,-1.2e3]}"#).unwrap();
        assert_eq!(parse(&j.dump()).unwrap(), j);
    }
    #[test]
    fn rejects_duplicates_and_bad_numbers() {
        for x in ["{\"x\":1,\"x\":2}", "01", "1e999", "[1,]", r#""\ud800""#] {
            assert!(parse(x).is_err(), "{x}");
        }
    }
}
