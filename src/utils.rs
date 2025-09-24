use std::io::Cursor;

use reqwest::blocking::get;
use pdb::PDB;


/// Downloads the appropriate symbol file from the URL and returns a PDB handle
pub fn download_pdb(url: &str) ->Result<PDB<'_, Cursor<Vec<u8>>>, Box<dyn std::error::Error>> {
    // Download the bytes into memory
    let response = get(url)?;
    if !response.status().is_success() {
        return Err(format!("[!] Failed to download PDB, status: {}", response.status()).into());
    }

    let bytes = response.bytes()?.to_vec();

    // Wrap in a cursor so it acts like a file
    let cursor = Cursor::new(bytes);

    // Open the PDB directly from memory
    let pdb = PDB::open(cursor)?;

    Ok(pdb)
}
