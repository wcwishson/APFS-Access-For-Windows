//! The program files inside the launcher: a list of names and sizes, then all contents in one
//! block that Windows compresses (LZMS).

use std::io::{Error, Result};
use std::path::Path;

use windows_sys::Win32::Storage::Compression::{
    CloseCompressor, CloseDecompressor, Compress, CreateCompressor, CreateDecompressor, Decompress, SetCompressorInformation,
    COMPRESS_ALGORITHM_LZMS, COMPRESS_INFORMATION_CLASS_BLOCK_SIZE,
};

const MAGIC: &[u8; 8] = b"APFSPKG1";
/// Larger blocks compress better; this is the largest one Windows takes.
static BLOCK: u32 = 64 << 20;

/// A file of the program: its path with `/` between folders, and its content.
pub type File = (String, Vec<u8>);

fn collect(folder: &Path, prefix: &str, files: &mut Vec<File>) -> Result<()> {
    for entry in std::fs::read_dir(folder)? {
        let entry = entry?;
        let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
        if entry.file_type()?.is_dir() {
            collect(&entry.path(), &format!("{name}/"), files)?;
        } else {
            files.push((name, std::fs::read(entry.path())?));
        }
    }
    Ok(())
}

/// Packs a folder; the same files always give the same package.
pub fn pack(folder: &Path) -> Result<Vec<u8>> {
    let mut files = Vec::new();
    collect(folder, "", &mut files)?;
    files.sort();
    let mut list = String::new();
    let mut content = Vec::new();
    for (name, bytes) in &files {
        list += &format!("{} {name}\n", bytes.len());
        content.extend_from_slice(bytes);
    }
    let mut package = MAGIC.to_vec();
    package.extend((list.len() as u32).to_le_bytes());
    package.extend((content.len() as u64).to_le_bytes());
    package.extend(list.as_bytes());
    package.extend(compress(&content)?);
    Ok(package)
}

/// The files of a package.
pub fn unpack(package: &[u8]) -> Result<Vec<File>> {
    let damaged = || Error::other("The program files inside APFS Access.exe are missing or damaged. Download it again.");
    let rest = package.strip_prefix(MAGIC).ok_or_else(damaged)?;
    let (list, rest) = rest.split_first_chunk::<4>().ok_or_else(damaged)?;
    let (content, rest) = rest.split_first_chunk::<8>().ok_or_else(damaged)?;
    let (list, compressed) = rest.split_at_checked(u32::from_le_bytes(*list) as usize).ok_or_else(damaged)?;
    let mut content = &decompress(compressed, u64::from_le_bytes(*content) as usize)?[..];
    let mut files = Vec::new();
    for line in std::str::from_utf8(list).map_err(|_| damaged())?.lines() {
        let (size, name) = line.split_once(' ').ok_or_else(damaged)?;
        let is_inside = |part: &str| !part.is_empty() && part != "." && part != ".." && !part.contains([':', '\\']);
        let (bytes, after) = size.parse().ok().and_then(|size| content.split_at_checked(size)).ok_or_else(damaged)?;
        if !name.split('/').all(is_inside) {
            return Err(damaged());
        }
        files.push((name.to_string(), bytes.to_vec()));
        content = after;
    }
    if content.is_empty() && !files.is_empty() { Ok(files) } else { Err(damaged()) }
}

fn done(result: i32) -> Result<()> {
    if result == 0 { Err(Error::last_os_error()) } else { Ok(()) }
}

fn compress(content: &[u8]) -> Result<Vec<u8>> {
    let mut packed = vec![0; content.len() + content.len() / 8 + 4096];
    let (mut handle, mut size) = (std::ptr::null_mut(), 0);
    // SAFETY: the buffers have the sizes given with them; the compressor is closed after its use.
    unsafe {
        done(CreateCompressor(COMPRESS_ALGORITHM_LZMS, std::ptr::null(), &mut handle))?;
        SetCompressorInformation(handle, COMPRESS_INFORMATION_CLASS_BLOCK_SIZE, (&raw const BLOCK).cast(), 4);
        let result = Compress(handle, content.as_ptr().cast(), content.len(), packed.as_mut_ptr().cast(), packed.len(), &mut size);
        let result = done(result);
        CloseCompressor(handle);
        result?;
    }
    packed.truncate(size);
    Ok(packed)
}

fn decompress(packed: &[u8], size: usize) -> Result<Vec<u8>> {
    const LARGEST: usize = 1 << 30;
    if size > LARGEST {
        return Err(Error::other("The program files are too large."));
    }
    let mut content = vec![0; size];
    let (mut handle, mut written) = (std::ptr::null_mut(), 0);
    // SAFETY: as in `compress`.
    unsafe {
        done(CreateDecompressor(COMPRESS_ALGORITHM_LZMS, std::ptr::null(), &mut handle))?;
        let result = Decompress(handle, packed.as_ptr().cast(), packed.len(), content.as_mut_ptr().cast(), size, &mut written);
        let result = done(result);
        CloseDecompressor(handle);
        result?;
    }
    content.truncate(written);
    Ok(content)
}
