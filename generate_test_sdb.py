import struct

def build_test_sdb(filepath):
    # 1. Header: Major version (3), Minor version (0), Magic (b"sdbf")
    header = struct.pack("<II4s", 3, 0, b"sdbf")
    
    # 2. String Table Builder
    # Helper to append UTF-16LE strings and track their offsets
    string_table_data = bytearray()
    
    def add_string(text):
        offset = len(string_table_data) + 6  # Account for the 6-byte TAG_STRINGTABLE header
        encoded = text.encode("utf-16-le") + b"\x00\x00"
        item = struct.pack("<HI", 0x8801, len(encoded)) + encoded
        string_table_data.extend(item)
        return offset
        
    # Register strings in the table
    str_db_name = add_string("Test Diagnostic Database")
    str_app_name = add_string("Test Diagnostic Application")
    str_exe_name = add_string("notepad.exe")
    str_shim_name = add_string("InjectDll")
    str_shim_args = add_string("C:\\Users\\Public\\dummy.dll")
    
    # Construct TAG_MATCHING_FILE (0x7008)
    # Matches solely on filename (to trigger Weak Matching Criteria warning!)
    match_contents = struct.pack("<HI", 0x6001, str_exe_name)
    matching_file = struct.pack("<HI", 0x7008, len(match_contents)) + match_contents
    
    # Construct TAG_SHIM_REF (0x7009)
    # Mock InjectDll shim (to trigger High-Risk Shim and Suspicious Path warnings!)
    shim_contents = (
        struct.pack("<HI", 0x6001, str_shim_name) +
        struct.pack("<HI", 0x6010, str_shim_args)
    )
    shim_ref = struct.pack("<HI", 0x7009, len(shim_contents)) + shim_contents
    
    # Construct TAG_EXE (0x7007)
    exe_contents = (
        struct.pack("<HI", 0x6001, str_exe_name) +
        matching_file +
        shim_ref
    )
    exe_container = struct.pack("<HI", 0x7007, len(exe_contents)) + exe_contents
    
    # Construct TAG_APP (0x7005)
    app_contents = (
        struct.pack("<HI", 0x6001, str_app_name) +
        exe_container
    )
    app_container = struct.pack("<HI", 0x7005, len(app_contents)) + app_contents
    
    # Construct TAG_DATABASE (0x7001)
    guid_bytes = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x10\x11\x12\x13\x14\x15\x16"
    db_contents = (
        struct.pack("<HI", 0x6001, str_db_name) +
        struct.pack("<HI", 0x9007, 16) + guid_bytes +
        app_container
    )
    database_container = struct.pack("<HI", 0x7001, len(db_contents)) + db_contents
    
    # Construct String Table Container (0x7801)
    string_table = struct.pack("<HI", 0x7801, len(string_table_data)) + bytes(string_table_data)
    
    # Build complete binary file
    full_sdb = header + database_container + string_table
    
    with open(filepath, "wb") as f:
        f.write(full_sdb)
    print(f"[+] Benign test SDB with security observables generated at: {filepath}")

if __name__ == "__main__":
    build_test_sdb("test_mock.sdb")
