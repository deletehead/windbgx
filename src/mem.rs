use std::sync::Mutex;
use std::collections::HashMap;

//use winapi::um::memoryapi::WriteProcessMemory;
use windows::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows::Win32::System::Threading::GetCurrentProcess;


// Module-level static HashMap
lazy_static::lazy_static! {
    static ref VA_TO_PA_MAPPING: Mutex<HashMap<u64, u64>> = Mutex::new(HashMap::new());
}


/// Add a VA->PA mapping
pub fn add_mapping(va_base: u64, pa_base: u64) {
    let mut mapping = VA_TO_PA_MAPPING.lock().unwrap();
    mapping.insert(va_base, pa_base);
    //println!("[+] Added mapping: VA 0x{:016X} -> PA 0x{:016X}", va_base, pa_base);
}


/// Find local virtual address for a given physical address
pub fn find_local_map_from_physical(phys_addr_to_check: u64) -> Option<u64> {
    let mapping = VA_TO_PA_MAPPING.lock().unwrap();
    let phys_base = phys_addr_to_check & !0xFFF;  // Get physical page base
    let offset = phys_addr_to_check & 0xFFF;      // Get offset within page
    
    for (&va_base, &pa_base) in mapping.iter() {
        if phys_base == pa_base {
            return Some(va_base + offset);
        }
    }
    None
}


/// Get all current mappings (for debugging)
pub fn print_all_mappings() {
    let mapping = VA_TO_PA_MAPPING.lock().unwrap();
    println!("[*] Current VA->PA mappings:");
    for (&va, &pa) in mapping.iter() {
        println!("    VA 0x{:016X} -> PA 0x{:016X}", va, pa);
    }
}


/// Read a QWORD (u64) from a virtual address, handling physical memory mapping as needed
pub fn read_qword(target_va: u64) -> windows::core::Result<u64> {
    read_memory::<u64>(target_va)
}

/// Read a DWORD (u32) from a virtual address, handling physical memory mapping as needed
pub fn read_dword(target_va: u64) -> windows::core::Result<u32> {
    read_memory::<u32>(target_va)
}

/*
/// Read a WORD (u16) from a virtual address, handling physical memory mapping as needed
pub fn read_word(target_va: u64) -> windows::core::Result<u16> {
    read_memory::<u16>(target_va)
}

/// Read a BYTE (u8) from a virtual address, handling physical memory mapping as needed
pub fn read_byte(target_va: u64) -> windows::core::Result<u8> {
    read_memory::<u8>(target_va)
}
*/

/// Generic memory reading function - handles the core logic for all data types
fn read_memory<T: Copy + Default>(target_va: u64) -> windows::core::Result<T> {
    // Step 1: Convert target virtual address to physical address
    let target_pa = unsafe {
        match crate::xp::ioctl_get_pa_from_va(target_va) {
            Ok(pa) => pa,
            Err(err) => {
                eprintln!("[-] Failed to resolve VA->PA for 0x{:016X}, error: {}", target_va, err);
                std::process::exit(-1);
            }
        }
    };

    // Step 2: Check if we already have a mapping for this physical address
    match find_local_map_from_physical(target_pa) {
        Some(local_va) => {
            // Physical address is already mapped - read directly
            read_from_local_va::<T>(local_va)
        }
        None => {
            // Physical address not mapped - create new mapping and read
            create_mapping_and_read::<T>(target_pa)
        }
    }
}

/// Read directly from a local virtual address
fn read_from_local_va<T: Copy + Default>(local_va: u64) -> windows::core::Result<T> {
    let mut buffer: T = T::default();
    
    unsafe {
        ReadProcessMemory(
            GetCurrentProcess(),
            local_va as *const _,
            &mut buffer as *mut _ as *mut _,
            size_of::<T>(),
            None,
        )?;
    }
    
    Ok(buffer)
}

/// Create a new physical memory mapping and read from it
fn create_mapping_and_read<T: Copy + Default>(target_pa: u64) -> windows::core::Result<T> {
    // Calculate page base and offset
    let pa_base = target_pa & !0xFFF;
    let pa_offset = target_pa & 0xFFF;
    
    // Map the physical page into our virtual address space
    let mapped_va_base = unsafe {
        match crate::xp::ioctl_map_physical_memory_pg(pa_base) {
            Ok(va_base) => va_base,
            Err(err) => {
                eprintln!("[-] Failed to map physical page 0x{:016X}, error: 0x{:X}", pa_base, err);
                std::process::exit(-1);
            }
        }
    };
    
    // Store the mapping for future use
    add_mapping(mapped_va_base, pa_base);
    
    // Calculate the final local virtual address
    let local_va = mapped_va_base + pa_offset;
    
    // Read from the mapped address
    read_from_local_va::<T>(local_va)
}




/// Write a QWORD (u64) to a virtual address, handling physical memory mapping as needed
pub fn write_qword(target_va: u64, value: u64) -> windows::core::Result<()> {
    write_memory(target_va, value)
}

/// Write a DWORD (u32) to a virtual address, handling physical memory mapping as needed
pub fn write_dword(target_va: u64, value: u32) -> windows::core::Result<()> {
    write_memory(target_va, value)
}

/*
/// Write a WORD (u16) to a virtual address, handling physical memory mapping as needed
pub fn write_word(target_va: u64, value: u16) -> windows::core::Result<()> {
    write_memory(target_va, value)
}

/// Write a BYTE (u8) to a virtual address, handling physical memory mapping as needed
pub fn write_byte(target_va: u64, value: u8) -> windows::core::Result<()> {
    write_memory(target_va, value)
}
*/

/// Generic memory writing function - handles the core logic for all data types
fn write_memory<T: Copy>(target_va: u64, value: T) -> windows::core::Result<()> {
    // Step 1: Convert target virtual address to physical address
    let target_pa = unsafe {
        match crate::xp::ioctl_get_pa_from_va(target_va) {
            Ok(pa) => pa,
            Err(err) => {
                eprintln!("[-] Failed to resolve VA->PA for 0x{:016X}, error: {}", target_va, err);
                std::process::exit(-1);
            }
        }
    };

    // Step 2: Check if we already have a mapping for this physical address
    match find_local_map_from_physical(target_pa) {
        Some(local_va) => {
            // Physical address is already mapped - write directly
            write_to_local_va(local_va, value)
        }
        None => {
            // Physical address not mapped - create new mapping and write
            create_mapping_and_write(target_pa, value)
        }
    }
}

/// Write directly to a local virtual address
fn write_to_local_va<T: Copy>(local_va: u64, value: T) -> windows::core::Result<()> {
    unsafe {
        WriteProcessMemory(
            GetCurrentProcess(),
            local_va as *mut _,
            &value as *const _ as *const _,
            size_of::<T>(),
            None,
        )?;
    }
    
    Ok(())
}

/// Create a new physical memory mapping and write to it
fn create_mapping_and_write<T: Copy>(target_pa: u64, value: T) -> windows::core::Result<()> {
    // Calculate page base and offset
    let pa_base = target_pa & !0xFFF;
    let pa_offset = target_pa & 0xFFF;
    
    // Map the physical page into our virtual address space
    let mapped_va_base = unsafe {
        match crate::xp::ioctl_map_physical_memory_pg(pa_base) {
            Ok(va_base) => va_base,
            Err(err) => {
                eprintln!("[-] Failed to map physical page 0x{:016X}, error: 0x{:X}", pa_base, err);
                std::process::exit(-1);
            }
        }
    };
    
    // Store the mapping for future use
    add_mapping(mapped_va_base, pa_base);
    
    // Calculate the final local virtual address
    let local_va = mapped_va_base + pa_offset;
    
    // Write to the mapped address
    write_to_local_va(local_va, value)
}
