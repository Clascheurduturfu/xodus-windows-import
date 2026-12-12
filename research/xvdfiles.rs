// Research harness: enumerate package images exactly as `xodus-cli run` does,
// without touching any licence. Mirrors commands/run.rs (nexus-backend 9b55c2d).
//   cargo run -p msixvc --example xvdfiles -- <container>
use std::collections::HashMap;

use msixvc::xvd::{SegmentFile, XvdFile};
use tokio::io::AsyncReadExt;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).expect("usage: xvdfiles <container>");
    let mut file = tokio::fs::OpenOptions::new()
        .read(true)
        .open(path)
        .await
        .expect("open container");
    let xvd = XvdFile::parse(&mut file).await.expect("XvdFile::parse");
    let files = xvd.parse_user_package_files(&mut file).await.expect("parse_user_package_files");
    eprintln!("content_id={} package_files={}", xvd.content_id(), files.len());
    let mut lfiles: HashMap<String, SegmentFile> = HashMap::new();
    for (k, v) in &files {
        if k == "SegmentMetadata.bin" {
            lfiles = xvd.parse_segment_metadata(&mut file, v).await.expect("parse_segment_metadata");
        }
    }
    if lfiles.is_empty() {
        match xvd.parse_ntfs_segment_metadata(&mut file, false).await {
            Ok(sfiles) => {
                eprintln!("parse_ntfs_segment_metadata: {} files (classic path)", sfiles.len());
                lfiles.extend(sfiles);
            }
            Err(error) => {
                eprintln!("parse_ntfs_segment_metadata FAILED: {error}");
                std::process::exit(2);
            }
        }
    } else {
        eprintln!("SegmentMetadata.bin: {} files", lfiles.len());
    }
    if std::env::args().any(|a| a == "--plain") {
        // The plain NTFS view `run` merges on top of SegmentMetadata.bin (errors are ignored there).
        match xvd.parse_ntfs_segment_metadata(&mut file, true).await {
            Ok(plain) => {
                let mut rows: Vec<(&String, &SegmentFile)> = plain.iter().collect();
                rows.sort_by_key(|(_, s)| s.offset);
                eprintln!("plain NTFS view: {} files", rows.len());
                for (n, s) in rows {
                    println!("{}\t{}\t{}\tplain", n, s.offset, s.length);
                }
            }
            Err(error) => eprintln!("plain NTFS view FAILED: {error}"),
        }
        return;
    }
    let mut rows: Vec<(&String, &SegmentFile)> = lfiles.iter().collect();
    rows.sort_by_key(|(_, s)| s.offset);
    for (n, s) in rows {
        println!("{}\t{}\t{}\t{}", n, s.offset, s.length, s.keep_encrypted);
    }
}
