//! FUSE filesystem implementation backed by the encrypted vault adapter.

#[cfg(unix)]
use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
use std::{
    collections::HashMap,
    ffi::{OsStr, OsString},
    fs::{File, OpenOptions},
    time::{Duration, SystemTime},
};

use fuser::{
    FileAttr, FileType, Filesystem, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty,
    ReplyEntry, ReplyOpen, ReplyWrite, Request,
};
use zeroize::Zeroize;

use crate::{
    filesystem::backing_store::{BackingStoreError, EncryptedBackingStore},
    vault::{AtomicVaultPersistence, ManifestEntry, VaultSession},
};

const ROOT_INO: u64 = 1;
const TTL: Duration = Duration::from_secs(1);

struct Node {
    entry: ManifestEntry,
    size: u64,
    perm: u16,
    uid: u32,
    gid: u32,
    atime: SystemTime,
    mtime: SystemTime,
    ctime: SystemTime,
    links: u32,
}
struct Handle {
    ino: u64,
    readable: bool,
    writable: bool,
    append: bool,
}

/// Single-directory FUSE filesystem whose file data is stored only as `.qvlt` ciphertext.
pub struct EncryptedQuantumVaultFs {
    session: VaultSession<AtomicVaultPersistence>,
    store: EncryptedBackingStore,
    nodes: HashMap<u64, Node>,
    names: HashMap<OsString, u64>,
    handles: HashMap<u64, Handle>,
    next_handle: u64,
    uid: u32,
    gid: u32,
    #[cfg(unix)]
    _mount_lock: File,
}

impl EncryptedQuantumVaultFs {
    pub fn new(
        session: VaultSession<AtomicVaultPersistence>,
        store: EncryptedBackingStore,
    ) -> Result<Self, BackingStoreError> {
        #[cfg(unix)]
        let mount_lock = {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(store.vault_dir().join(".qvmount.lock"))?;
            // One active FUSE mount per vault keeps read/modify/write cycles serialized
            // across processes as well as within this filesystem instance.
            let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if result != 0 {
                return Err(BackingStoreError::Io(std::io::Error::last_os_error()));
            }
            file
        };
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let mut nodes = HashMap::new();
        let mut names = HashMap::new();
        for entry in &session.manifest()?.entries {
            store.file_nonce_counter(&session, entry.file_id)?;
            let secret = store.read_file(&session, entry.file_id)?;
            let now = SystemTime::now();
            let node = Node {
                entry: entry.clone(),
                size: secret.len() as u64,
                perm: 0o644,
                uid,
                gid,
                atime: now,
                mtime: now,
                ctime: now,
                links: 1,
            };
            names.insert(OsString::from(&entry.name), entry.ino);
            nodes.insert(entry.ino, node);
        }
        Ok(Self {
            session,
            store,
            nodes,
            names,
            handles: HashMap::new(),
            next_handle: 1,
            uid,
            gid,
            #[cfg(unix)]
            _mount_lock: mount_lock,
        })
    }

    fn root_attr(&self) -> FileAttr {
        let now = SystemTime::now();
        FileAttr {
            ino: ROOT_INO,
            size: 0,
            blocks: 0,
            atime: now,
            mtime: now,
            ctime: now,
            crtime: now,
            kind: FileType::Directory,
            perm: 0o755,
            nlink: 2,
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }
    fn attr(node: &Node) -> FileAttr {
        FileAttr {
            ino: node.entry.ino,
            size: node.size,
            blocks: node.size.div_ceil(512),
            atime: node.atime,
            mtime: node.mtime,
            ctime: node.ctime,
            crtime: node.ctime,
            kind: FileType::RegularFile,
            perm: node.perm,
            nlink: node.links,
            uid: node.uid,
            gid: node.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }
    fn valid_name(name: &OsStr) -> bool {
        !name.is_empty()
            && name != "."
            && name != ".."
            && name
                .to_str()
                .is_some_and(|s| !s.contains('/') && !s.contains('\\') && !s.contains('\0'))
    }
    fn allocate_handle(&mut self, ino: u64, flags: i32) -> u64 {
        let fh = self.next_handle;
        self.next_handle = self.next_handle.saturating_add(1);
        let mode = flags & libc::O_ACCMODE;
        self.handles.insert(
            fh,
            Handle {
                ino,
                readable: mode != libc::O_WRONLY,
                writable: mode != libc::O_RDONLY,
                append: flags & libc::O_APPEND != 0,
            },
        );
        fh
    }
    fn load(&self, ino: u64) -> Result<Vec<u8>, BackingStoreError> {
        let node = self
            .nodes
            .get(&ino)
            .ok_or(BackingStoreError::FileNotFound)?;
        Ok(self
            .store
            .read_file(&self.session, node.entry.file_id)?
            .expose()
            .to_vec())
    }
    fn save(&self, ino: u64, data: &[u8]) -> Result<(), BackingStoreError> {
        let node = self
            .nodes
            .get(&ino)
            .ok_or(BackingStoreError::FileNotFound)?;
        self.store
            .write_file(&self.session, node.entry.file_id, data)
            .map(|_| ())
    }
    fn write_contents(
        &mut self,
        ino: u64,
        offset: usize,
        input: &[u8],
        append: bool,
    ) -> Result<usize, BackingStoreError> {
        if input.is_empty() {
            return Ok(0);
        }
        let mut data = self.load(ino)?;
        let start = if append { data.len() } else { offset };
        let Some(end) = start.checked_add(input.len()) else {
            data.zeroize();
            return Err(BackingStoreError::Io(std::io::Error::from_raw_os_error(
                libc::EFBIG,
            )));
        };
        if end > data.len() {
            if data.try_reserve(end - data.len()).is_err() {
                data.zeroize();
                return Err(BackingStoreError::Io(std::io::Error::from_raw_os_error(
                    libc::ENOMEM,
                )));
            }
            data.resize(end, 0);
        }
        data[start..end].copy_from_slice(input);
        let result = self.save(ino, &data);
        if result.is_ok()
            && let Some(node) = self.nodes.get_mut(&ino)
        {
            node.size = data.len() as u64;
            node.mtime = SystemTime::now();
            node.ctime = node.mtime;
        }
        data.zeroize();
        result.map(|()| input.len())
    }
    fn resize_contents(&mut self, ino: u64, size: usize) -> Result<(), BackingStoreError> {
        let mut data = self.load(ino)?;
        if size > data.len() && data.try_reserve(size - data.len()).is_err() {
            data.zeroize();
            return Err(BackingStoreError::Io(std::io::Error::from_raw_os_error(
                libc::ENOMEM,
            )));
        }
        data.resize(size, 0);
        let result = self.save(ino, &data);
        if result.is_ok()
            && let Some(node) = self.nodes.get_mut(&ino)
        {
            node.size = size as u64;
            node.mtime = SystemTime::now();
            node.ctime = node.mtime;
        }
        data.zeroize();
        result
    }
    fn create_node(
        &mut self,
        name: &OsStr,
        mode: u32,
        umask: u32,
        uid: u32,
        gid: u32,
    ) -> Result<u64, BackingStoreError> {
        let name = name.to_str().ok_or(BackingStoreError::FileNotFound)?;
        let entry = self.store.create_file(&mut self.session, name)?;
        let now = SystemTime::now();
        let ino = entry.ino;
        self.names.insert(OsString::from(name), ino);
        self.nodes.insert(
            ino,
            Node {
                entry,
                size: 0,
                perm: (mode & !umask & 0o7777) as u16,
                uid,
                gid,
                atime: now,
                mtime: now,
                ctime: now,
                links: 1,
            },
        );
        Ok(ino)
    }
}

impl Filesystem for EncryptedQuantumVaultFs {
    fn lookup(&mut self, _: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        if parent != ROOT_INO {
            reply.error(libc::ENOTDIR);
            return;
        }
        match self.names.get(name).and_then(|i| self.nodes.get(i)) {
            Some(n) => reply.entry(&TTL, &Self::attr(n), 0),
            None => reply.error(libc::ENOENT),
        }
    }
    fn getattr(&mut self, _: &Request<'_>, ino: u64, _: Option<u64>, reply: ReplyAttr) {
        if ino == ROOT_INO {
            reply.attr(&TTL, &self.root_attr())
        } else if let Some(n) = self.nodes.get(&ino) {
            reply.attr(&TTL, &Self::attr(n))
        } else {
            reply.error(libc::ENOENT)
        }
    }
    fn readdir(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        _: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        if ino != ROOT_INO {
            reply.error(libc::ENOTDIR);
            return;
        }
        let mut entries = vec![
            (ROOT_INO, FileType::Directory, OsString::from(".")),
            (ROOT_INO, FileType::Directory, OsString::from("..")),
        ];
        let mut names: Vec<_> = self.names.iter().collect();
        names.sort_by(|a, b| a.0.cmp(b.0));
        for (n, i) in names {
            entries.push((*i, FileType::RegularFile, n.clone()))
        }
        for (i, (ino, kind, name)) in entries.iter().enumerate().skip(offset.max(0) as usize) {
            if reply.add(*ino, (i + 1) as i64, *kind, name) {
                break;
            }
        }
        reply.ok()
    }
    fn open(&mut self, _: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        if !self.nodes.contains_key(&ino) {
            reply.error(libc::ENOENT);
            return;
        }
        if !matches!(
            flags & libc::O_ACCMODE,
            libc::O_RDONLY | libc::O_WRONLY | libc::O_RDWR
        ) {
            reply.error(libc::EINVAL);
            return;
        }
        if flags & libc::O_TRUNC != 0 && flags & libc::O_ACCMODE != libc::O_RDONLY {
            match self.save(ino, &[]) {
                Ok(()) => {
                    if let Some(n) = self.nodes.get_mut(&ino) {
                        n.size = 0;
                        n.mtime = SystemTime::now();
                        n.ctime = n.mtime
                    }
                }
                Err(e) => {
                    reply.error(errno(&e));
                    return;
                }
            }
        }
        let Some(node) = self.nodes.get(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        let file_id = node.entry.file_id;
        let filename = node.entry.name.clone();
        if let Err(error) = self.store.file_nonce_counter(&self.session, file_id) {
            reply.error(errno(&error));
            return;
        }
        let mut authenticated = match self.load(ino) {
            Ok(data) => data,
            Err(error) => {
                reply.error(errno(&error));
                return;
            }
        };
        authenticated.zeroize();
        match self.store.open_file(&self.session, &filename) {
            Ok(_) => {}
            Err(e) => {
                reply.error(errno(&e));
                return;
            }
        }
        let fh = self.allocate_handle(ino, flags);
        reply.opened(fh, 0)
    }
    fn create(
        &mut self,
        req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        reply: ReplyCreate,
    ) {
        if parent != ROOT_INO {
            reply.error(libc::ENOTDIR);
            return;
        }
        if !matches!(
            flags & libc::O_ACCMODE,
            libc::O_RDONLY | libc::O_WRONLY | libc::O_RDWR
        ) {
            reply.error(libc::EINVAL);
            return;
        }
        if !Self::valid_name(name) {
            reply.error(libc::EINVAL);
            return;
        }
        if self.names.contains_key(name) {
            reply.error(libc::EEXIST);
            return;
        }
        match self.create_node(name, mode, umask, req.uid(), req.gid()) {
            Ok(ino) => {
                let name_text = name.to_str().unwrap_or_default();
                if let Err(e) = self.store.open_file(&self.session, name_text) {
                    reply.error(errno(&e));
                    return;
                }
                let fh = self.allocate_handle(ino, flags);
                let a = Self::attr(&self.nodes[&ino]);
                reply.created(&TTL, &a, 0, fh, 0)
            }
            Err(e) => reply.error(errno(&e)),
        }
    }
    fn read(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        size: u32,
        _: i32,
        _: Option<u64>,
        reply: ReplyData,
    ) {
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        if !self
            .handles
            .get(&fh)
            .is_some_and(|h| h.ino == ino && h.readable)
        {
            reply.error(libc::EBADF);
            return;
        }
        match self.load(ino) {
            Ok(mut data) => {
                let start = offset as usize;
                let end = start.saturating_add(size as usize).min(data.len());
                let out = if start >= data.len() {
                    &[][..]
                } else {
                    &data[start..end]
                };
                reply.data(out);
                data.zeroize();
                if let Some(n) = self.nodes.get_mut(&ino) {
                    n.atime = SystemTime::now()
                }
            }
            Err(e) => reply.error(errno(&e)),
        }
    }
    fn write(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        input: &[u8],
        _: u32,
        _: i32,
        _: Option<u64>,
        reply: ReplyWrite,
    ) {
        let Some(h) = self.handles.get(&fh) else {
            reply.error(libc::EBADF);
            return;
        };
        if h.ino != ino || !h.writable {
            reply.error(libc::EBADF);
            return;
        }
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        let append = h.append;
        match self.write_contents(ino, offset as usize, input, append) {
            Ok(count) => reply.written(count.min(u32::MAX as usize) as u32),
            Err(e) => reply.error(errno(&e)),
        }
    }
    fn setattr(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<fuser::TimeOrNow>,
        mtime: Option<fuser::TimeOrNow>,
        _: Option<SystemTime>,
        _: Option<u64>,
        _: Option<SystemTime>,
        _: Option<SystemTime>,
        _: Option<SystemTime>,
        _: Option<u32>,
        reply: ReplyAttr,
    ) {
        if ino == ROOT_INO {
            reply.error(libc::EISDIR);
            return;
        }
        if !self.nodes.contains_key(&ino) {
            reply.error(libc::ENOENT);
            return;
        }
        if let Some(new_size) = size {
            let Ok(new_size) = usize::try_from(new_size) else {
                reply.error(libc::EFBIG);
                return;
            };
            if let Err(e) = self.resize_contents(ino, new_size) {
                reply.error(errno(&e));
                return;
            }
        }
        let now = SystemTime::now();
        let Some(n) = self.nodes.get_mut(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        if let Some(v) = mode {
            n.perm = (v & 0o7777) as u16
        }
        if let Some(v) = uid {
            n.uid = v
        }
        if let Some(v) = gid {
            n.gid = v
        }
        if size.is_some() {
            n.mtime = now
        }
        if let Some(v) = atime {
            n.atime = match v {
                fuser::TimeOrNow::Now => now,
                fuser::TimeOrNow::SpecificTime(t) => t,
            }
        }
        if let Some(v) = mtime {
            n.mtime = match v {
                fuser::TimeOrNow::Now => now,
                fuser::TimeOrNow::SpecificTime(t) => t,
            }
        }
        n.ctime = now;
        let attr = Self::attr(n);
        reply.attr(&TTL, &attr)
    }
    fn unlink(&mut self, _: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        if parent != ROOT_INO {
            reply.error(libc::ENOTDIR);
            return;
        }
        let Some(&ino) = self.names.get(name) else {
            reply.error(libc::ENOENT);
            return;
        };
        let Some(node) = self.nodes.get(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        let filename = node.entry.name.clone();
        match self.store.delete_file(&mut self.session, &filename) {
            Ok(()) => {
                self.names.remove(name);
                if self.handles.values().any(|h| h.ino == ino) {
                    if let Some(n) = self.nodes.get_mut(&ino) {
                        n.links = 0
                    }
                } else {
                    self.nodes.remove(&ino);
                }
                reply.ok()
            }
            Err(e) => reply.error(errno(&e)),
        }
    }
    fn flush(&mut self, _: &Request<'_>, ino: u64, fh: u64, _: u64, reply: ReplyEmpty) {
        if self.handles.get(&fh).is_some_and(|h| h.ino == ino) {
            reply.ok()
        } else {
            reply.error(libc::EBADF)
        }
    }
    fn fsync(&mut self, _: &Request<'_>, ino: u64, fh: u64, _: bool, reply: ReplyEmpty) {
        if self.handles.get(&fh).is_some_and(|h| h.ino == ino) {
            reply.ok()
        } else {
            reply.error(libc::EBADF)
        }
    }
    fn release(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        fh: u64,
        _: i32,
        _: Option<u64>,
        _: bool,
        reply: ReplyEmpty,
    ) {
        if let Some(h) = self.handles.remove(&fh) {
            if h.ino != ino {
                reply.error(libc::EBADF);
                return;
            }
            let file_id = self.nodes.get(&ino).map(|node| node.entry.file_id);
            if self.nodes.get(&ino).is_some_and(|n| n.links == 0)
                && !self.handles.values().any(|x| x.ino == ino)
            {
                self.nodes.remove(&ino);
            }
            if let Some(file_id) = file_id
                && let Err(error) = self.store.close_file(file_id)
            {
                reply.error(errno(&error));
                return;
            }
        }
        reply.ok()
    }
}

impl Drop for EncryptedQuantumVaultFs {
    fn drop(&mut self) {
        self.session.lock();
    }
}

fn errno(err: &BackingStoreError) -> i32 {
    match err {
        BackingStoreError::FileNotFound | BackingStoreError::MissingEncryptedFile => libc::ENOENT,
        BackingStoreError::Vault(crate::vault::VaultError::DuplicateFilename) => libc::EEXIST,
        BackingStoreError::Vault(crate::vault::VaultError::RevisionConflict) => libc::EAGAIN,
        BackingStoreError::Io(e) => e.raw_os_error().unwrap_or(libc::EIO),
        _ => libc::EIO,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn temp_dir() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "qv-encrypted-fs-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn encrypted_filesystem_mutations_persist_and_never_store_plaintext() {
        let dir = temp_dir();
        let session = VaultSession::init(&dir, b"correct horse battery staple").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();
        let mut fs = EncryptedQuantumVaultFs::new(session, store).unwrap();
        let ino = fs
            .create_node(
                OsStr::new("record.txt"),
                0o600,
                0,
                unsafe { libc::getuid() },
                unsafe { libc::getgid() },
            )
            .unwrap();
        fs.write_contents(ino, 0, b"hello world", false).unwrap();
        assert_eq!(fs.write_contents(ino, 64, b"", false).unwrap(), 0);
        fs.write_contents(ino, 6, b"vault", false).unwrap();
        fs.write_contents(ino, 0, b"!", true).unwrap();
        assert_eq!(fs.load(ino).unwrap(), b"hello vault!");
        fs.resize_contents(ino, 5).unwrap();
        fs.resize_contents(ino, 9).unwrap();
        assert_eq!(fs.load(ino).unwrap(), b"hello\0\0\0\0");
        let large = vec![0x73; 2 * 1024 * 1024 + 19];
        fs.write_contents(ino, 0, &large, false).unwrap();
        assert_eq!(fs.nodes[&ino].size, large.len() as u64);
        for item in fs::read_dir(&dir).unwrap() {
            let p = item.unwrap().path();
            if p.is_file() {
                let bytes = fs::read(p).unwrap();
                assert!(
                    !bytes
                        .windows(large.len().min(64))
                        .any(|w| w == &large[..large.len().min(64)])
                );
            }
        }
        drop(fs);
        let session = VaultSession::unlock(&dir, b"correct horse battery staple").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();
        let fs = EncryptedQuantumVaultFs::new(session, store).unwrap();
        assert_eq!(fs.nodes[&ino].size, large.len() as u64);
        assert_eq!(fs.load(ino).unwrap(), large);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn wrong_password_and_ciphertext_tampering_fail_closed() {
        let dir = temp_dir();
        let mut session = VaultSession::init(&dir, b"right password").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();
        let entry = store.create_file(&mut session, "data.txt").unwrap();
        store
            .write_file(&session, entry.file_id, b"recognizable secret")
            .unwrap();
        assert!(VaultSession::unlock(&dir, b"wrong password").is_err());
        let path = dir.join(format!(
            "{}.qvlt",
            crate::filesystem::backing_store::file_id_hex(&entry.file_id)
        ));
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        fs::write(&path, bytes).unwrap();
        assert!(store.read_file(&session, entry.file_id).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
