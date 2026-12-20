//! FUSE filesystem implementation backed by the encrypted vault adapter.

#[cfg(unix)]
use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
use std::{
    collections::HashMap,
    ffi::{OsStr, OsString},
    fs::{File, OpenOptions},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use fuser::{
    FileAttr, FileType, Filesystem, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty,
    ReplyEntry, ReplyOpen, ReplyWrite, Request,
};
use zeroize::Zeroize;

use crate::{
    filesystem::backing_store::{
        AuthenticatedFileSnapshot, BackingStoreError, EncryptedBackingStore,
    },
    vault::{AtomicVaultPersistence, ManifestEntry, VaultSession},
};

const ROOT_INO: u64 = 1;
const TTL: Duration = Duration::from_secs(1);
const INTERNAL_PREFIX: &str = "qvfs1-";
const DIR_META_MAGIC: &[u8; 6] = b"QVDIR1";

struct Node {
    entry: ManifestEntry,
    name: OsString,
    parent: u64,
    kind: FileType,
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
    authenticated: Option<AuthenticatedFileSnapshot>,
}

/// Hierarchical FUSE filesystem whose file data and directory metadata are encrypted.
pub struct EncryptedQuantumVaultFs {
    session: VaultSession<AtomicVaultPersistence>,
    store: EncryptedBackingStore,
    nodes: HashMap<u64, Node>,
    names: HashMap<(u64, OsString), u64>,
    dirty: HashMap<u64, Vec<u8>>,
    handles: HashMap<u64, Handle>,
    next_handle: u64,
    shutdown_status: Arc<Mutex<Option<String>>>,
    shutdown_completed: Arc<AtomicBool>,
    uid: u32,
    gid: u32,
    #[cfg(unix)]
    _mount_lock: File,
}

fn internal_name(parent: u64, kind: FileType, name: &OsStr) -> Result<String, BackingStoreError> {
    let Some(name) = name.to_str() else {
        return Err(BackingStoreError::FileNotFound);
    };
    let marker = match kind {
        FileType::Directory => 'd',
        FileType::RegularFile => 'f',
        _ => return Err(BackingStoreError::FileNotFound),
    };
    let hex: String = name
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let key = format!("{INTERNAL_PREFIX}{marker}-{parent}-{hex}");
    if key.len() > 255 {
        return Err(BackingStoreError::Io(std::io::Error::from_raw_os_error(
            libc::ENAMETOOLONG,
        )));
    }
    Ok(key)
}

fn decode_internal_name(key: &str) -> Option<(u64, FileType, OsString)> {
    let tail = key.strip_prefix(INTERNAL_PREFIX)?;
    let mut parts = tail.splitn(3, '-');
    let kind = match parts.next()? {
        "d" => FileType::Directory,
        "f" => FileType::RegularFile,
        _ => return None,
    };
    let parent = parts.next()?.parse().ok()?;
    let hex = parts.next()?;
    if hex.is_empty() || hex.len() % 2 != 0 {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let pair = std::str::from_utf8(pair).ok()?;
        bytes.push(u8::from_str_radix(pair, 16).ok()?);
    }
    let name = String::from_utf8(bytes).ok()?;
    if !EncryptedQuantumVaultFs::valid_name(OsStr::new(&name)) {
        return None;
    }
    Some((parent, kind, OsString::from(name)))
}

fn encode_dir_metadata(
    mode: u16,
    uid: u32,
    gid: u32,
    atime: SystemTime,
    mtime: SystemTime,
    ctime: SystemTime,
) -> [u8; 52] {
    let mut bytes = [0_u8; 52];
    bytes[..6].copy_from_slice(DIR_META_MAGIC);
    bytes[6..8].copy_from_slice(&mode.to_be_bytes());
    bytes[8..12].copy_from_slice(&uid.to_be_bytes());
    bytes[12..16].copy_from_slice(&gid.to_be_bytes());
    for (index, timestamp) in [atime, mtime, ctime].into_iter().enumerate() {
        let offset = 16 + index * 12;
        let elapsed = timestamp.duration_since(UNIX_EPOCH).unwrap_or_default();
        bytes[offset..offset + 8].copy_from_slice(&elapsed.as_secs().to_be_bytes());
        bytes[offset + 8..offset + 12].copy_from_slice(&elapsed.subsec_nanos().to_be_bytes());
    }
    bytes
}

fn decode_dir_metadata(
    bytes: &[u8],
) -> Option<(u16, u32, u32, SystemTime, SystemTime, SystemTime)> {
    if bytes.len() != 52 || &bytes[..6] != DIR_META_MAGIC {
        return None;
    }
    let mut timestamps = [UNIX_EPOCH; 3];
    for (index, timestamp) in timestamps.iter_mut().enumerate() {
        let offset = 16 + index * 12;
        let seconds = u64::from_be_bytes(bytes[offset..offset + 8].try_into().ok()?);
        let nanos = u32::from_be_bytes(bytes[offset + 8..offset + 12].try_into().ok()?);
        if nanos >= 1_000_000_000 {
            return None;
        }
        *timestamp = UNIX_EPOCH.checked_add(Duration::new(seconds, nanos))?;
    }
    Some((
        u16::from_be_bytes(bytes[6..8].try_into().ok()?),
        u32::from_be_bytes(bytes[8..12].try_into().ok()?),
        u32::from_be_bytes(bytes[12..16].try_into().ok()?),
        timestamps[0],
        timestamps[1],
        timestamps[2],
    ))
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
            let (parent, kind, name) = decode_internal_name(&entry.name).unwrap_or((
                ROOT_INO,
                FileType::RegularFile,
                OsString::from(&entry.name),
            ));
            let (size, perm, node_uid, node_gid, atime, mtime, ctime) = if kind
                == FileType::Directory
            {
                let (perm, node_uid, node_gid, atime, mtime, ctime) =
                    decode_dir_metadata(secret.expose()).ok_or(BackingStoreError::FileNotFound)?;
                (0, perm, node_uid, node_gid, atime, mtime, ctime)
            } else {
                (secret.expose().len() as u64, 0o644, uid, gid, now, now, now)
            };
            let node = Node {
                entry: entry.clone(),
                name: name.clone(),
                parent,
                kind,
                size,
                perm,
                uid: node_uid,
                gid: node_gid,
                atime,
                mtime,
                ctime,
                links: if kind == FileType::Directory { 2 } else { 1 },
            };
            if names.insert((parent, name), entry.ino).is_some() {
                return Err(BackingStoreError::FileNotFound);
            }
            nodes.insert(entry.ino, node);
        }
        for node in nodes.values() {
            if node.parent != ROOT_INO
                && !nodes
                    .get(&node.parent)
                    .is_some_and(|parent| parent.kind == FileType::Directory)
            {
                return Err(BackingStoreError::FileNotFound);
            }
        }
        let mut directory_children: HashMap<u64, u32> = HashMap::new();
        for child in nodes
            .values()
            .filter(|node| node.kind == FileType::Directory)
        {
            if child.parent != ROOT_INO {
                *directory_children.entry(child.parent).or_default() += 1;
            }
        }
        for node in nodes
            .values_mut()
            .filter(|node| node.kind == FileType::Directory)
        {
            node.links = 2 + directory_children
                .get(&node.entry.ino)
                .copied()
                .unwrap_or(0);
        }
        Ok(Self {
            session,
            store,
            nodes,
            names,
            dirty: HashMap::new(),
            handles: HashMap::new(),
            next_handle: 1,
            shutdown_status: Arc::new(Mutex::new(None)),
            shutdown_completed: Arc::new(AtomicBool::new(false)),
            uid,
            gid,
            #[cfg(unix)]
            _mount_lock: mount_lock,
        })
    }

    fn root_attr(&self) -> FileAttr {
        let now = SystemTime::now();
        let child_dirs = self
            .nodes
            .values()
            .filter(|node| node.parent == ROOT_INO && node.kind == FileType::Directory)
            .count() as u32;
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
            nlink: 2 + child_dirs,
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
            kind: node.kind,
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
    fn directory_exists(&self, ino: u64) -> bool {
        ino == ROOT_INO
            || self
                .nodes
                .get(&ino)
                .is_some_and(|node| node.kind == FileType::Directory)
    }
    fn directory_links(&self, ino: u64) -> u32 {
        2 + self
            .nodes
            .values()
            .filter(|node| node.parent == ino && node.kind == FileType::Directory)
            .count() as u32
    }
    fn node_attr(&self, node: &Node) -> FileAttr {
        let mut attr = Self::attr(node);
        if node.kind == FileType::Directory {
            attr.nlink = self.directory_links(node.entry.ino);
        }
        attr
    }
    fn directory_entries(&self, ino: u64) -> Result<Vec<(u64, FileType, OsString)>, i32> {
        if !self.directory_exists(ino) {
            return Err(libc::ENOTDIR);
        }
        let parent = self.nodes.get(&ino).map_or(ROOT_INO, |node| node.parent);
        let mut entries = vec![
            (ino, FileType::Directory, OsString::from(".")),
            (parent, FileType::Directory, OsString::from("..")),
        ];
        let mut children: Vec<_> = self
            .nodes
            .values()
            .filter(|node| node.parent == ino && node.links > 0)
            .collect();
        children.sort_by(|a, b| a.name.cmp(&b.name));
        for node in children {
            entries.push((node.entry.ino, node.kind, node.name.clone()));
        }
        Ok(entries)
    }
    fn allocate_handle(
        &mut self,
        ino: u64,
        flags: i32,
        authenticated: Option<AuthenticatedFileSnapshot>,
    ) -> u64 {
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
                authenticated,
            },
        );
        fh
    }

    fn invalidate_authenticated_caches(&mut self, ino: u64) {
        for handle in self.handles.values_mut().filter(|handle| handle.ino == ino) {
            handle.authenticated = None;
        }
    }

    /// Returns a status handle that the mount process can inspect after unmount.
    pub fn shutdown_status_handle(&self) -> Arc<Mutex<Option<String>>> {
        Arc::clone(&self.shutdown_status)
    }

    /// Returns a signal set after the FUSE destroy callback has completed.
    pub fn shutdown_completed_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown_completed)
    }

    fn commit_all_dirty(&mut self) {
        let dirty_inodes: Vec<u64> = self.dirty.keys().copied().collect();
        let mut first_error = None;
        for ino in dirty_inodes {
            if let Err(error) = self.commit_dirty(ino) {
                first_error.get_or_insert_with(|| error.to_string());
            }
        }
        if let Ok(mut status) = self.shutdown_status.lock() {
            *status = first_error;
        }
    }

    fn load(&self, ino: u64) -> Result<Vec<u8>, BackingStoreError> {
        if let Some(data) = self.dirty.get(&ino) {
            return Ok(data.clone());
        }
        self.load_persisted(ino)
    }
    fn load_persisted(&self, ino: u64) -> Result<Vec<u8>, BackingStoreError> {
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
        self.invalidate_authenticated_caches(ino);
        let (mut data, was_dirty) = match self.dirty.remove(&ino) {
            Some(data) => (data, true),
            None => (self.load_persisted(ino)?, false),
        };
        let start = if append { data.len() } else { offset };
        let Some(end) = start.checked_add(input.len()) else {
            if was_dirty {
                self.dirty.insert(ino, data);
            } else {
                data.zeroize();
            }
            return Err(BackingStoreError::Io(std::io::Error::from_raw_os_error(
                libc::EFBIG,
            )));
        };
        if end > data.len() {
            if data.try_reserve(end - data.len()).is_err() {
                if was_dirty {
                    self.dirty.insert(ino, data);
                } else {
                    data.zeroize();
                }
                return Err(BackingStoreError::Io(std::io::Error::from_raw_os_error(
                    libc::ENOMEM,
                )));
            }
            data.resize(end, 0);
        }
        data[start..end].copy_from_slice(input);
        if let Some(node) = self.nodes.get_mut(&ino) {
            node.size = data.len() as u64;
            node.mtime = SystemTime::now();
            node.ctime = node.mtime;
        }
        self.dirty.insert(ino, data);
        Ok(input.len())
    }
    fn commit_dirty(&mut self, ino: u64) -> Result<(), BackingStoreError> {
        let Some(data) = self.dirty.get(&ino) else {
            return Ok(());
        };
        self.save(ino, data)?;
        if let Some(mut data) = self.dirty.remove(&ino) {
            data.zeroize();
        }
        Ok(())
    }
    fn resize_contents(&mut self, ino: u64, size: usize) -> Result<(), BackingStoreError> {
        self.invalidate_authenticated_caches(ino);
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
            && let Some(mut pending) = self.dirty.remove(&ino)
        {
            pending.zeroize();
        }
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
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        uid: u32,
        gid: u32,
    ) -> Result<u64, BackingStoreError> {
        if !self.directory_exists(parent) {
            return Err(BackingStoreError::FileNotFound);
        }
        let key = internal_name(parent, FileType::RegularFile, name)?;
        if self.names.contains_key(&(parent, name.to_os_string())) {
            return Err(BackingStoreError::Vault(
                crate::vault::VaultError::DuplicateFilename,
            ));
        }
        let entry = self.store.create_file(&mut self.session, &key)?;
        let now = SystemTime::now();
        let ino = entry.ino;
        self.names.insert((parent, name.to_os_string()), ino);
        self.nodes.insert(
            ino,
            Node {
                entry,
                name: name.to_os_string(),
                parent,
                kind: FileType::RegularFile,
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

    fn create_directory(
        &mut self,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        uid: u32,
        gid: u32,
    ) -> Result<u64, BackingStoreError> {
        if !self.directory_exists(parent) {
            return Err(BackingStoreError::FileNotFound);
        }
        if self.names.contains_key(&(parent, name.to_os_string())) {
            return Err(BackingStoreError::Vault(
                crate::vault::VaultError::DuplicateFilename,
            ));
        }
        let key = internal_name(parent, FileType::Directory, name)?;
        let entry = self.store.create_file(&mut self.session, &key)?;
        let ino = entry.ino;
        let perm = (mode & !umask & 0o7777) as u16;
        let now = SystemTime::now();
        let metadata = encode_dir_metadata(perm, uid, gid, now, now, now);
        if let Err(error) = self
            .store
            .write_file(&self.session, entry.file_id, &metadata)
        {
            let _ = self.store.delete_file(&mut self.session, &key);
            return Err(error);
        }
        self.names.insert((parent, name.to_os_string()), ino);
        self.nodes.insert(
            ino,
            Node {
                entry,
                name: name.to_os_string(),
                parent,
                kind: FileType::Directory,
                size: 0,
                perm,
                uid,
                gid,
                atime: now,
                mtime: now,
                ctime: now,
                links: 2,
            },
        );
        if parent != ROOT_INO
            && let Some(parent_node) = self.nodes.get_mut(&parent)
        {
            parent_node.links = parent_node.links.saturating_add(1);
        }
        Ok(ino)
    }

    fn rename_node(
        &mut self,
        parent: u64,
        name: &OsStr,
        new_parent: u64,
        new_name: &OsStr,
    ) -> Result<(), BackingStoreError> {
        if !self.directory_exists(parent) || !self.directory_exists(new_parent) {
            return Err(BackingStoreError::FileNotFound);
        }
        if parent == new_parent && name == new_name {
            return Ok(());
        }
        let ino = *self
            .names
            .get(&(parent, name.to_os_string()))
            .ok_or(BackingStoreError::FileNotFound)?;
        if self
            .names
            .contains_key(&(new_parent, new_name.to_os_string()))
        {
            return Err(BackingStoreError::Vault(
                crate::vault::VaultError::DuplicateFilename,
            ));
        }
        let node = self
            .nodes
            .get(&ino)
            .ok_or(BackingStoreError::FileNotFound)?;
        if node.kind == FileType::Directory {
            let mut ancestor = new_parent;
            while ancestor != ROOT_INO {
                if ancestor == ino {
                    return Err(BackingStoreError::Io(std::io::Error::from_raw_os_error(
                        libc::EINVAL,
                    )));
                }
                ancestor = self
                    .nodes
                    .get(&ancestor)
                    .ok_or(BackingStoreError::FileNotFound)?
                    .parent;
            }
        }
        let old_key = node.entry.name.clone();
        let file_id = node.entry.file_id;
        let kind = node.kind;
        let new_key = internal_name(new_parent, kind, new_name)?;
        let now = SystemTime::now();
        if kind == FileType::Directory {
            let metadata =
                encode_dir_metadata(node.perm, node.uid, node.gid, node.atime, node.mtime, now);
            self.store.write_file(&self.session, file_id, &metadata)?;
        }
        self.session.rename_file(&old_key, &new_key)?;
        self.names.remove(&(parent, name.to_os_string()));
        self.names
            .insert((new_parent, new_name.to_os_string()), ino);
        let node = self
            .nodes
            .get_mut(&ino)
            .ok_or(BackingStoreError::FileNotFound)?;
        node.entry.name = new_key;
        node.name = new_name.to_os_string();
        node.parent = new_parent;
        node.ctime = now;
        Ok(())
    }

    fn unlink_node(&mut self, parent: u64, name: &OsStr) -> Result<(), BackingStoreError> {
        let ino = *self
            .names
            .get(&(parent, name.to_os_string()))
            .ok_or(BackingStoreError::FileNotFound)?;
        let node = self
            .nodes
            .get(&ino)
            .ok_or(BackingStoreError::FileNotFound)?;
        if node.kind == FileType::Directory {
            return Err(BackingStoreError::Io(std::io::Error::from_raw_os_error(
                libc::EISDIR,
            )));
        }
        let key = node.entry.name.clone();
        self.store.delete_file(&mut self.session, &key)?;
        self.names.remove(&(parent, name.to_os_string()));
        if self.handles.values().any(|handle| handle.ino == ino) {
            if let Some(node) = self.nodes.get_mut(&ino) {
                node.links = 0;
            }
        } else {
            if let Some(mut pending) = self.dirty.remove(&ino) {
                pending.zeroize();
            }
            self.nodes.remove(&ino);
        }
        Ok(())
    }

    fn rmdir_node(&mut self, parent: u64, name: &OsStr) -> Result<(), BackingStoreError> {
        let ino = *self
            .names
            .get(&(parent, name.to_os_string()))
            .ok_or(BackingStoreError::FileNotFound)?;
        let node = self
            .nodes
            .get(&ino)
            .ok_or(BackingStoreError::FileNotFound)?;
        if node.kind != FileType::Directory {
            return Err(BackingStoreError::Io(std::io::Error::from_raw_os_error(
                libc::ENOTDIR,
            )));
        }
        if self
            .nodes
            .values()
            .any(|child| child.parent == ino && child.links > 0)
        {
            return Err(BackingStoreError::Io(std::io::Error::from_raw_os_error(
                libc::ENOTEMPTY,
            )));
        }
        let key = node.entry.name.clone();
        self.store.delete_file(&mut self.session, &key)?;
        self.names.remove(&(parent, name.to_os_string()));
        self.nodes.remove(&ino);
        if parent != ROOT_INO
            && let Some(parent_node) = self.nodes.get_mut(&parent)
        {
            parent_node.links = parent_node.links.saturating_sub(1);
        }
        Ok(())
    }
}

impl Filesystem for EncryptedQuantumVaultFs {
    fn destroy(&mut self) {
        self.commit_all_dirty();
        self.shutdown_completed.store(true, Ordering::Release);
    }

    fn lookup(&mut self, _: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        if !self.directory_exists(parent) {
            reply.error(libc::ENOTDIR);
            return;
        }
        if name == OsStr::new(".") {
            if let Some(node) = self.nodes.get(&parent) {
                reply.entry(&TTL, &self.node_attr(node), 0);
            } else if parent == ROOT_INO {
                reply.entry(&TTL, &self.root_attr(), 0);
            } else {
                reply.error(libc::ENOENT);
            }
            return;
        }
        if name == OsStr::new("..") {
            let parent_ino = self.nodes.get(&parent).map_or(ROOT_INO, |node| node.parent);
            if parent_ino == ROOT_INO {
                reply.entry(&TTL, &self.root_attr(), 0);
            } else if let Some(node) = self.nodes.get(&parent_ino) {
                reply.entry(&TTL, &self.node_attr(node), 0);
            } else {
                reply.error(libc::ENOENT);
            }
            return;
        }
        match self
            .names
            .get(&(parent, name.to_os_string()))
            .and_then(|i| self.nodes.get(i))
        {
            Some(n) => reply.entry(&TTL, &self.node_attr(n), 0),
            None => reply.error(libc::ENOENT),
        }
    }
    fn getattr(&mut self, _: &Request<'_>, ino: u64, _: Option<u64>, reply: ReplyAttr) {
        if ino == ROOT_INO {
            reply.attr(&TTL, &self.root_attr())
        } else if let Some(n) = self.nodes.get(&ino) {
            reply.attr(&TTL, &self.node_attr(n))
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
        let entries = match self.directory_entries(ino) {
            Ok(entries) => entries,
            Err(error) => {
                reply.error(error);
                return;
            }
        };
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
        if !self
            .nodes
            .get(&ino)
            .is_some_and(|node| node.kind == FileType::RegularFile)
        {
            reply.error(libc::EISDIR);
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
            self.invalidate_authenticated_caches(ino);
            match self.save(ino, &[]) {
                Ok(()) => {
                    if let Some(mut pending) = self.dirty.remove(&ino) {
                        pending.zeroize();
                    }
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
        let authenticated = match self.store.read_file_snapshot(&self.session, file_id) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                reply.error(errno(&error));
                return;
            }
        };
        match self.store.open_file(&self.session, &filename) {
            Ok(_) => {}
            Err(e) => {
                reply.error(errno(&e));
                return;
            }
        }
        let authenticated = if flags & libc::O_ACCMODE == libc::O_WRONLY {
            None
        } else {
            Some(authenticated)
        };
        let fh = self.allocate_handle(ino, flags, authenticated);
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
        if !self.directory_exists(parent) {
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
        if self.names.contains_key(&(parent, name.to_os_string())) {
            reply.error(libc::EEXIST);
            return;
        }
        match self.create_node(parent, name, mode, umask, req.uid(), req.gid()) {
            Ok(ino) => {
                let name_text = self.nodes[&ino].entry.name.clone();
                if let Err(e) = self.store.open_file(&self.session, &name_text) {
                    reply.error(errno(&e));
                    return;
                }
                let fh = self.allocate_handle(ino, flags, None);
                let a = self.node_attr(&self.nodes[&ino]);
                reply.created(&TTL, &a, 0, fh, 0)
            }
            Err(e) => reply.error(errno(&e)),
        }
    }
    fn mkdir(
        &mut self,
        req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        reply: ReplyEntry,
    ) {
        if !self.directory_exists(parent) {
            reply.error(libc::ENOTDIR);
            return;
        }
        if !Self::valid_name(name) {
            reply.error(libc::EINVAL);
            return;
        }
        match self.create_directory(parent, name, mode, umask, req.uid(), req.gid()) {
            Ok(ino) => reply.entry(&TTL, &self.node_attr(&self.nodes[&ino]), 0),
            Err(error) => reply.error(errno(&error)),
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
        if !self
            .nodes
            .get(&ino)
            .is_some_and(|node| node.kind == FileType::RegularFile)
        {
            reply.error(libc::EISDIR);
            return;
        }
        let start = offset as usize;
        if self.dirty.contains_key(&ino) {
            match self.load(ino) {
                Ok(mut data) => {
                    let end = start.saturating_add(size as usize).min(data.len());
                    let out = if start >= data.len() {
                        &[][..]
                    } else {
                        &data[start..end]
                    };
                    reply.data(out);
                    data.zeroize();
                }
                Err(error) => {
                    reply.error(errno(&error));
                    return;
                }
            }
        } else {
            if self
                .handles
                .get(&fh)
                .is_some_and(|handle| handle.authenticated.is_none())
            {
                let Some(file_id) = self.nodes.get(&ino).map(|node| node.entry.file_id) else {
                    reply.error(libc::ENOENT);
                    return;
                };
                let snapshot = match self.store.read_file_snapshot(&self.session, file_id) {
                    Ok(snapshot) => snapshot,
                    Err(error) => {
                        reply.error(errno(&error));
                        return;
                    }
                };
                if let Some(handle) = self.handles.get_mut(&fh) {
                    handle.authenticated = Some(snapshot);
                } else {
                    reply.error(libc::EBADF);
                    return;
                }
            }
            let Some(file_id) = self.nodes.get(&ino).map(|node| node.entry.file_id) else {
                reply.error(libc::ENOENT);
                return;
            };
            let Some(snapshot) = self
                .handles
                .get(&fh)
                .and_then(|handle| handle.authenticated.as_ref())
            else {
                reply.error(libc::EBADF);
                return;
            };
            if let Err(error) = self
                .store
                .validate_file_snapshot(&self.session, file_id, snapshot)
            {
                reply.error(errno(&error));
                return;
            }
            let plaintext = snapshot.plaintext.expose();
            let end = start.saturating_add(size as usize).min(plaintext.len());
            let out = if start >= plaintext.len() {
                &[][..]
            } else {
                &plaintext[start..end]
            };
            reply.data(out);
        }
        if let Some(node) = self.nodes.get_mut(&ino) {
            node.atime = SystemTime::now();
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
        if !self
            .nodes
            .get(&ino)
            .is_some_and(|node| node.kind == FileType::RegularFile)
        {
            reply.error(libc::EISDIR);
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
            if !self
                .nodes
                .get(&ino)
                .is_some_and(|node| node.kind == FileType::RegularFile)
            {
                reply.error(libc::EISDIR);
                return;
            }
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
        let Some(existing) = self.nodes.get(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        let is_dir = existing.kind == FileType::Directory;
        let new_perm = mode.map_or(existing.perm, |v| (v & 0o7777) as u16);
        let new_uid = uid.unwrap_or(existing.uid);
        let new_gid = gid.unwrap_or(existing.gid);
        let new_atime = atime.map_or(existing.atime, |value| match value {
            fuser::TimeOrNow::Now => now,
            fuser::TimeOrNow::SpecificTime(time) => time,
        });
        let new_mtime =
            mtime.map_or(
                if size.is_some() { now } else { existing.mtime },
                |value| match value {
                    fuser::TimeOrNow::Now => now,
                    fuser::TimeOrNow::SpecificTime(time) => time,
                },
            );
        if is_dir {
            let metadata =
                encode_dir_metadata(new_perm, new_uid, new_gid, new_atime, new_mtime, now);
            if let Err(error) =
                self.store
                    .write_file(&self.session, existing.entry.file_id, &metadata)
            {
                reply.error(errno(&error));
                return;
            }
        }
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
        n.atime = new_atime;
        n.mtime = new_mtime;
        n.ctime = now;
        let attr = Self::attr(n);
        reply.attr(&TTL, &attr)
    }
    fn unlink(&mut self, _: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        if !self.directory_exists(parent) {
            reply.error(libc::ENOTDIR);
            return;
        }
        match self.unlink_node(parent, name) {
            Ok(()) => reply.ok(),
            Err(error) => reply.error(errno(&error)),
        }
    }
    fn rmdir(&mut self, _: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        if !self.directory_exists(parent) {
            reply.error(libc::ENOTDIR);
            return;
        }
        match self.rmdir_node(parent, name) {
            Ok(()) => reply.ok(),
            Err(error) => reply.error(errno(&error)),
        }
    }
    fn rename(
        &mut self,
        _: &Request<'_>,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        flags: u32,
        reply: ReplyEmpty,
    ) {
        if flags != 0 {
            reply.error(libc::EINVAL);
            return;
        }
        if !Self::valid_name(newname) {
            reply.error(libc::EINVAL);
            return;
        }
        let was_directory = self
            .names
            .get(&(parent, name.to_os_string()))
            .and_then(|ino| self.nodes.get(ino))
            .is_some_and(|node| node.kind == FileType::Directory);
        match self.rename_node(parent, name, newparent, newname) {
            Ok(()) => {
                if was_directory && parent != newparent {
                    if parent != ROOT_INO
                        && let Some(node) = self.nodes.get_mut(&parent)
                    {
                        node.links = node.links.saturating_sub(1);
                    }
                    if newparent != ROOT_INO
                        && let Some(node) = self.nodes.get_mut(&newparent)
                    {
                        node.links = node.links.saturating_add(1);
                    }
                }
                reply.ok();
            }
            Err(error) => reply.error(errno(&error)),
        }
    }
    fn flush(&mut self, _: &Request<'_>, ino: u64, fh: u64, _: u64, reply: ReplyEmpty) {
        if self.handles.get(&fh).is_some_and(|h| h.ino == ino) {
            match self.commit_dirty(ino) {
                Ok(()) => reply.ok(),
                Err(error) => reply.error(errno(&error)),
            }
        } else {
            reply.error(libc::EBADF)
        }
    }
    fn fsync(&mut self, _: &Request<'_>, ino: u64, fh: u64, _: bool, reply: ReplyEmpty) {
        if self.handles.get(&fh).is_some_and(|h| h.ino == ino) {
            match self.commit_dirty(ino) {
                Ok(()) => reply.ok(),
                Err(error) => reply.error(errno(&error)),
            }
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
            let commit_result = self.commit_dirty(ino);
            let file_id = self.nodes.get(&ino).map(|node| node.entry.file_id);
            if self.nodes.get(&ino).is_some_and(|n| n.links == 0)
                && !self.handles.values().any(|x| x.ino == ino)
            {
                if let Some(mut pending) = self.dirty.remove(&ino) {
                    pending.zeroize();
                }
                self.nodes.remove(&ino);
            }
            if let Some(file_id) = file_id
                && let Err(error) = self.store.close_file(file_id)
            {
                reply.error(errno(&error));
                return;
            }
            if let Err(error) = commit_result {
                reply.error(errno(&error));
                return;
            }
        }
        reply.ok()
    }
}

impl Drop for EncryptedQuantumVaultFs {
    fn drop(&mut self) {
        self.commit_all_dirty();
        for data in self.dirty.values_mut() {
            data.zeroize();
        }
        self.dirty.clear();
        self.handles.clear();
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
                ROOT_INO,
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
        let shutdown_status = fs.shutdown_status_handle();
        drop(fs);
        assert_eq!(*shutdown_status.lock().unwrap(), None);
        let session = VaultSession::unlock(&dir, b"correct horse battery staple").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();
        let fs = EncryptedQuantumVaultFs::new(session, store).unwrap();
        assert_eq!(fs.nodes[&ino].size, large.len() as u64);
        assert_eq!(fs.load(ino).unwrap(), large);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn file_writes_invalidate_open_handle_plaintext_snapshots() {
        let dir = temp_dir();
        let session = VaultSession::init(&dir, b"cache invalidation test password").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();
        let mut filesystem = EncryptedQuantumVaultFs::new(session, store).unwrap();
        let ino = filesystem
            .create_node(
                ROOT_INO,
                OsStr::new("cached.txt"),
                0o600,
                0,
                unsafe { libc::getuid() },
                unsafe { libc::getgid() },
            )
            .unwrap();
        let file_id = filesystem.nodes[&ino].entry.file_id;
        let snapshot = filesystem
            .store
            .read_file_snapshot(&filesystem.session, file_id)
            .unwrap();
        let fh = filesystem.allocate_handle(ino, libc::O_RDWR, Some(snapshot));
        assert!(filesystem.handles[&fh].authenticated.is_some());

        filesystem
            .write_contents(ino, 0, b"new plaintext", false)
            .unwrap();
        assert!(filesystem.handles[&fh].authenticated.is_none());
        assert_eq!(filesystem.load(ino).unwrap(), b"new plaintext");

        drop(filesystem);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn shutdown_commit_failure_is_reported_to_mount_process() {
        let dir = temp_dir();
        let session = VaultSession::init(&dir, b"shutdown failure password").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();
        let mut filesystem = EncryptedQuantumVaultFs::new(session, store).unwrap();
        let ino = filesystem
            .create_node(
                ROOT_INO,
                OsStr::new("pending.txt"),
                0o600,
                0,
                unsafe { libc::getuid() },
                unsafe { libc::getgid() },
            )
            .unwrap();
        filesystem
            .write_contents(ino, 0, b"pending shutdown data", false)
            .unwrap();

        let file_id = filesystem.nodes[&ino].entry.file_id;
        let file_id_hex: String = file_id.iter().map(|byte| format!("{byte:02x}")).collect();
        fs::remove_file(dir.join(format!("{file_id_hex}.qvnc"))).unwrap();
        let shutdown_status = filesystem.shutdown_status_handle();

        Filesystem::destroy(&mut filesystem);

        assert!(shutdown_status.lock().unwrap().is_some());
        drop(filesystem);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fragmented_ten_megabyte_writes_reserve_nonces_and_encrypt_once() {
        use crate::file_crypto::DEFAULT_CHUNK_SIZE;
        use sha2::{Digest, Sha256};
        use std::time::Instant;

        let dir = temp_dir();
        let session = VaultSession::init(&dir, b"large buffered write password").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();
        let mut filesystem = EncryptedQuantumVaultFs::new(session, store).unwrap();
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let ino = filesystem
            .create_node(ROOT_INO, OsStr::new("large.bin"), 0o600, 0, uid, gid)
            .unwrap();
        let file_id = filesystem.nodes[&ino].entry.file_id;
        let total_bytes = 10 * 1024 * 1024;
        let write_size = 4 * 1024;
        let write_buffer = vec![0x5A; write_size];
        let started = Instant::now();
        let mut expected_hash = Sha256::new();

        for offset in (0..total_bytes).step_by(write_size) {
            let count = (total_bytes - offset).min(write_size);
            assert_eq!(
                filesystem
                    .write_contents(ino, offset, &write_buffer[..count], false)
                    .unwrap(),
                count
            );
            expected_hash.update(&write_buffer[..count]);
        }
        assert_eq!(filesystem.dirty.get(&ino).unwrap().len(), total_bytes);
        assert_eq!(
            filesystem
                .store
                .file_nonce_counter(&filesystem.session, file_id)
                .unwrap(),
            1,
            "fragmented writes should not encrypt or reserve nonces individually"
        );

        filesystem.commit_dirty(ino).unwrap();
        let expected_chunks = (total_bytes as u64).div_ceil(DEFAULT_CHUNK_SIZE as u64);
        assert_eq!(
            filesystem
                .store
                .file_nonce_counter(&filesystem.session, file_id)
                .unwrap(),
            1 + expected_chunks,
            "one durable range should be reserved for the encrypted snapshot"
        );
        eprintln!(
            "10 MiB written in {} 4 KiB calls and committed in {:.3}s",
            total_bytes / write_size,
            started.elapsed().as_secs_f64()
        );

        let shutdown_status = filesystem.shutdown_status_handle();
        drop(filesystem);
        let shutdown_status = shutdown_status.lock().unwrap().clone();
        let session = VaultSession::unlock(&dir, b"large buffered write password").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();
        let filesystem = EncryptedQuantumVaultFs::new(session, store).unwrap();
        let restored = filesystem.load(ino).unwrap();
        assert_eq!(restored.len(), total_bytes);
        assert_eq!(restored, vec![0x5A; total_bytes]);
        assert_eq!(Sha256::digest(&restored), expected_hash.finalize());
        assert_eq!(shutdown_status, None);
        drop(filesystem);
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

    #[test]
    fn nested_directories_files_rename_unlink_and_rmdir_persist() {
        let dir = temp_dir();
        let session = VaultSession::init(&dir, b"directory persistence password").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();
        let mut filesystem = EncryptedQuantumVaultFs::new(session, store).unwrap();
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };

        let parent = filesystem
            .create_directory(ROOT_INO, OsStr::new("test-folder"), 0o750, 0, uid, gid)
            .unwrap();
        let nested = filesystem
            .create_directory(parent, OsStr::new("nested"), 0o700, 0, uid, gid)
            .unwrap();
        let file = filesystem
            .create_node(nested, OsStr::new("memo.txt"), 0o640, 0, uid, gid)
            .unwrap();
        filesystem
            .write_contents(file, 0, b"nested encrypted content", false)
            .unwrap();

        let manifest = filesystem.session.manifest().unwrap();
        assert_eq!(manifest.entries.len(), 3);
        assert_eq!(manifest.next_ino, file + 1);
        assert!(manifest.entries.iter().any(|entry| {
            decode_internal_name(&entry.name)
                == Some((ROOT_INO, FileType::Directory, OsString::from("test-folder")))
        }));
        assert!(manifest.entries.iter().any(|entry| {
            decode_internal_name(&entry.name)
                == Some((parent, FileType::Directory, OsString::from("nested")))
        }));
        assert!(manifest.entries.iter().any(|entry| {
            decode_internal_name(&entry.name)
                == Some((nested, FileType::RegularFile, OsString::from("memo.txt")))
        }));

        let root_entries = filesystem.directory_entries(ROOT_INO).unwrap();
        assert!(root_entries.iter().any(|(ino, kind, name)| {
            *ino == parent && *kind == FileType::Directory && name == OsStr::new("test-folder")
        }));
        let nested_entries = filesystem.directory_entries(nested).unwrap();
        assert!(nested_entries.iter().any(|(ino, kind, name)| {
            *ino == file && *kind == FileType::RegularFile && name == OsStr::new("memo.txt")
        }));

        assert_eq!(filesystem.nodes[&parent].perm, 0o750);

        // Recreate the acceptance sequence: the complete tree and file data must
        // return after unlocking the same vault, before any rename operation.
        drop(filesystem);
        let session = VaultSession::unlock(&dir, b"directory persistence password").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();
        let mut filesystem = EncryptedQuantumVaultFs::new(session, store).unwrap();
        assert_eq!(
            filesystem.names[&(ROOT_INO, OsString::from("test-folder"))],
            parent
        );
        assert_eq!(
            filesystem.names[&(parent, OsString::from("nested"))],
            nested
        );
        assert!(
            filesystem
                .directory_entries(ROOT_INO)
                .unwrap()
                .iter()
                .any(|(ino, kind, name)| {
                    *ino == parent
                        && *kind == FileType::Directory
                        && name == OsStr::new("test-folder")
                })
        );
        assert!(
            filesystem
                .directory_entries(nested)
                .unwrap()
                .iter()
                .any(|(ino, kind, name)| {
                    *ino == file && *kind == FileType::RegularFile && name == OsStr::new("memo.txt")
                })
        );
        assert_eq!(filesystem.load(file).unwrap(), b"nested encrypted content");
        assert!(
            filesystem
                .rmdir_node(ROOT_INO, OsStr::new("test-folder"))
                .is_err()
        );
        filesystem
            .rename_node(
                ROOT_INO,
                OsStr::new("test-folder"),
                ROOT_INO,
                OsStr::new("archive"),
            )
            .unwrap();
        filesystem
            .rename_node(
                nested,
                OsStr::new("memo.txt"),
                nested,
                OsStr::new("renamed.txt"),
            )
            .unwrap();
        drop(filesystem);

        let session = VaultSession::unlock(&dir, b"directory persistence password").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();
        let mut filesystem = EncryptedQuantumVaultFs::new(session, store).unwrap();
        assert_eq!(
            filesystem.names[&(ROOT_INO, OsString::from("archive"))],
            parent
        );
        assert_eq!(
            filesystem.names[&(parent, OsString::from("nested"))],
            nested
        );
        let root_entries = filesystem.directory_entries(ROOT_INO).unwrap();
        assert!(root_entries.iter().any(|(ino, kind, name)| {
            *ino == parent && *kind == FileType::Directory && name == OsStr::new("archive")
        }));
        let restored_nested = filesystem.directory_entries(nested).unwrap();
        assert!(restored_nested.iter().any(|(ino, kind, name)| {
            *ino == file && *kind == FileType::RegularFile && name == OsStr::new("renamed.txt")
        }));
        assert_eq!(filesystem.nodes[&parent].perm, 0o750);
        assert_eq!(filesystem.nodes[&nested].perm, 0o700);
        assert_eq!(filesystem.load(file).unwrap(), b"nested encrypted content");

        filesystem
            .unlink_node(nested, OsStr::new("renamed.txt"))
            .unwrap();
        assert!(
            !filesystem
                .names
                .contains_key(&(nested, OsString::from("renamed.txt")))
        );
        filesystem.rmdir_node(parent, OsStr::new("nested")).unwrap();
        filesystem
            .rmdir_node(ROOT_INO, OsStr::new("archive"))
            .unwrap();
        assert!(filesystem.nodes.is_empty());

        drop(filesystem);

        let session = VaultSession::unlock(&dir, b"directory persistence password").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();
        let filesystem = EncryptedQuantumVaultFs::new(session, store).unwrap();
        assert!(filesystem.nodes.is_empty());
        assert!(filesystem.names.is_empty());
        assert!(filesystem.session.manifest().unwrap().entries.is_empty());

        drop(filesystem);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unlinked_open_file_is_hidden_and_does_not_block_rmdir() {
        let dir = temp_dir();
        let session = VaultSession::init(&dir, b"open unlink password").unwrap();
        let store = EncryptedBackingStore::new(&dir).unwrap();
        let mut filesystem = EncryptedQuantumVaultFs::new(session, store).unwrap();
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let directory = filesystem
            .create_directory(ROOT_INO, OsStr::new("folder"), 0o700, 0, uid, gid)
            .unwrap();
        let file = filesystem
            .create_node(directory, OsStr::new("open.txt"), 0o600, 0, uid, gid)
            .unwrap();
        let key = filesystem.nodes[&file].entry.name.clone();
        let file_id = filesystem.nodes[&file].entry.file_id;
        filesystem
            .store
            .open_file(&filesystem.session, &key)
            .unwrap();
        filesystem.allocate_handle(file, libc::O_RDWR, None);

        filesystem
            .unlink_node(directory, OsStr::new("open.txt"))
            .unwrap();
        assert_eq!(filesystem.load(file).unwrap(), b"");
        assert_eq!(filesystem.directory_entries(directory).unwrap().len(), 2);
        filesystem
            .rmdir_node(ROOT_INO, OsStr::new("folder"))
            .unwrap();

        filesystem.store.close_file(file_id).unwrap();
        filesystem.nodes.remove(&file);
        drop(filesystem);
        fs::remove_dir_all(dir).unwrap();
    }
}
