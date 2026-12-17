//! Bounded append-only reads from a specific Winwatch log generation.

use crate::platform::ffi;
use crate::process_starts::{Json, parse_json_with_max_depth};
use crate::record::timestamp_shape;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const MAX_RECORD_BYTES: u64 = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FileId(u32, u32, u32);

impl FileId {
    fn of(file: &File) -> io::Result<Self> {
        let (volume, high, low) = ffi::file_identity(file)?;
        Ok(Self(volume, high, low))
    }

    pub(super) fn directory(dir: &Path) -> io::Result<Self> {
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let handle = OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(dir)?;
        Self::of(&handle)
    }

    pub(super) fn parse(value: &str) -> Option<Self> {
        let mut parts = value.split('.');
        let mut word = || parts.next()?.parse::<u32>().ok();
        let id = Self(word()?, word()?, word()?);
        parts.next().is_none().then_some(id)
    }
}

impl fmt::Display for FileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Mark {
    current: Option<(FileId, u64)>,
    archive: Option<FileId>,
}

impl Mark {
    pub(super) fn parse(value: &str) -> Option<Self> {
        let (head, archive) = value.split_once(',')?;
        let current = if head == "-" {
            None
        } else {
            let (id, offset) = head.split_once(':')?;
            Some((FileId::parse(id)?, offset.parse().ok()?))
        };
        let archive = if archive == "-" {
            None
        } else {
            Some(FileId::parse(archive)?)
        };
        Some(Self { current, archive })
    }
}

impl fmt::Display for Mark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.current {
            Some((id, offset)) => write!(f, "{id}:{offset}")?,
            None => f.write_str("-")?,
        }
        match self.archive {
            Some(id) => write!(f, ",{id}"),
            None => f.write_str(",-"),
        }
    }
}

fn open(path: &Path) -> io::Result<Option<(File, FileId, u64)>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(invalid("expected a regular retained record file"));
    }
    let identity = FileId::of(&file)?;
    Ok(Some((file, identity, metadata.len())))
}

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) fn timestamp(row: &Json) -> Option<&str> {
    let time = row.get("at")?.as_str()?;
    timestamp_shape(time).then_some(time)
}

pub(super) fn event_at<'a>(row: &'a Json, kind: &str) -> io::Result<&'a str> {
    if row.get("kind").and_then(Json::as_str) != Some(kind) {
        return Err(invalid("unexpected retained sweep record kind"));
    }
    timestamp(row).ok_or_else(|| invalid("invalid retained observation time"))
}

pub(super) struct Stream {
    path: PathBuf,
    archive: PathBuf,
    mark: Mark,
    handle: Option<File>,
}

impl Stream {
    pub(super) fn open(dir: &Path, name: &str) -> io::Result<Self> {
        let path = dir.join(name);
        let archive = dir.join(format!("{name}.1"));
        let past = open(&archive)?.map(|(_, id, _)| id);
        let (handle, current) = match open(&path)? {
            Some((file, id, bytes)) => (Some(file), Some((id, bytes))),
            None => (None, None),
        };
        Ok(Self {
            path,
            archive,
            mark: Mark {
                current,
                archive: past,
            },
            handle,
        })
    }

    pub(super) fn verify(&self) -> io::Result<()> {
        let archive = open(&self.archive)?.map(|(_, id, _)| id);
        let current = open(&self.path)?.map(|(_, id, len)| (id, len));
        let matches = match (self.mark.current, current) {
            (Some((id, end)), Some((now, len))) => now == id && len >= end,
            (None, None) => true,
            _ => false,
        };
        if !matches || archive != self.mark.archive {
            return Err(invalid("retained stream changed during the read"));
        }
        Ok(())
    }

    pub(super) fn checkpoint(&mut self) -> io::Result<Mark> {
        if let Some((_, len)) = self.mark.current {
            check_boundary(self.handle.as_mut().expect("opened stream"), len)?;
        }
        Ok(self.mark)
    }

    pub(super) fn verify_cut(&mut self, from: Mark, cut: Mark) -> io::Result<()> {
        if from.archive != cut.archive || cut.archive != self.mark.archive {
            return Err(invalid("retained stream rotated around the handoff cut"));
        }
        let cut_len = match (from.current, cut.current, self.mark.current) {
            (None, None, _) => return Ok(()),
            (None, Some((id, cut)), Some((end_id, end))) if id == end_id && cut <= end => cut,
            (Some((id, start)), Some((cut_id, cut)), Some((end_id, end)))
                if id == cut_id && id == end_id && start <= cut && cut <= end =>
            {
                cut
            }
            _ => return Err(invalid("retained stream does not contain the handoff cut")),
        };
        check_boundary(self.handle.as_mut().expect("verified stream"), cut_len)
    }

    pub(super) fn read_since(
        &mut self,
        from: Mark,
        byte_limit: u64,
        mut row: impl FnMut(&Json) -> io::Result<()>,
    ) -> io::Result<u64> {
        if from.archive != self.mark.archive {
            return Err(invalid("retained stream rotated after the checkpoint"));
        }
        let offset = match (from.current, self.mark.current) {
            (Some((old, offset)), Some((new, _))) if old == new => offset,
            (Some(_), _) => return Err(invalid("retained stream was removed or replaced")),
            (None, _) => 0,
        };
        let Some((_, end)) = self.mark.current else {
            return Ok(0);
        };
        let bytes = end
            .checked_sub(offset)
            .ok_or_else(|| invalid("retained stream was truncated"))?;
        if bytes > byte_limit {
            return Err(invalid("sweep exceeds the retained read budget"));
        }
        let file = self.handle.as_mut().expect("opened stream");
        check_boundary(file, offset)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut reader = BufReader::new(file.take(bytes));
        let mut line = String::new();
        let mut remaining = bytes;
        while remaining > 0 {
            line.clear();
            let n = reader
                .by_ref()
                .take(MAX_RECORD_BYTES + 1)
                .read_line(&mut line)? as u64;
            if n > MAX_RECORD_BYTES {
                return Err(invalid("retained sweep record exceeds the line budget"));
            }
            if !line.ends_with('\n') {
                return Err(invalid("incomplete retained sweep record"));
            }
            let record = parse_json_with_max_depth(&line, 32)
                .map_err(|_| invalid("invalid retained sweep JSON"))?;
            row(&record)?;
            remaining -= n;
        }
        Ok(bytes)
    }
}

fn check_boundary(file: &mut File, offset: u64) -> io::Result<()> {
    if let Some(previous) = offset.checked_sub(1) {
        file.seek(SeekFrom::Start(previous))?;
        let mut tail = [0];
        file.read_exact(&mut tail)?;
        if tail[0] != b'\n' {
            return Err(invalid("checkpoint is at an incomplete record"));
        }
    }
    Ok(())
}
