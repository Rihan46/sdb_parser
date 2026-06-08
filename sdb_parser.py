#!/usr/bin/env python3
"""
Windows Shim Database (.sdb) Parser
A pure Python parser with zero dependencies to extract and analyze Windows compatibility databases.
Developed for security research, incident response, and forensic analysis of shimming persistence.
"""

import sys
import struct
import argparse
import json
import os

# SDB Tag Types (determined by the high 4 bits of the 16-bit Tag ID)
TAG_TYPE_NULL      = 0x1000  # Size: 0 bytes
TAG_TYPE_BYTE      = 0x2000  # Size: 1 byte
TAG_TYPE_WORD      = 0x3000  # Size: 2 bytes
TAG_TYPE_DWORD     = 0x4000  # Size: 4 bytes
TAG_TYPE_QWORD     = 0x5000  # Size: 8 bytes
TAG_TYPE_STRINGREF = 0x6000  # Size: 4 bytes (DWORD offset relative to TAG_STRINGTABLE)
TAG_TYPE_LIST      = 0x7000  # Size: Explicit 4-byte DWORD size follows Tag ID
TAG_TYPE_STRING    = 0x8000  # Size: Explicit 4-byte DWORD size follows Tag ID
TAG_TYPE_BINARY    = 0x9000  # Size: Explicit 4-byte DWORD size follows Tag ID

TYPE_NAMES = {
    0x1000: "NULL",
    0x2000: "BYTE",
    0x3000: "WORD",
    0x4000: "DWORD",
    0x5000: "QWORD",
    0x6000: "STRINGREF",
    0x7000: "LIST",
    0x8000: "STRING",
    0x9000: "BINARY"
}

# Mapping of known SDB Tag IDs to human-readable names
TAG_MAP = {
    # NULL Types
    0x1001: "TAG_INCLUDE",
    0x1002: "TAG_GENERAL",
    
    # BYTE Types
    
    # WORD Types
    
    # DWORD Types
    0x4001: "TAG_TAGID",
    0x4002: "TAG_SIZE",
    0x4003: "TAG_SHIM_TAGID",
    0x4004: "TAG_PATCH_TAGID",
    0x4005: "TAG_MODULE_TYPE",
    0x4007: "TAG_CHECKSUM",
    0x4008: "TAG_FLAG",
    0x4009: "TAG_BIN_FILE_VERSION",
    0x4021: "TAG_FLAGS",
    
    # QWORD Types
    0x5001: "TAG_TIME",
    0x5002: "TAG_BIN_PRODUCT_VERSION",
    
    # STRINGREF Types
    0x6001: "TAG_NAME",
    0x6002: "TAG_DESCRIPTION",
    0x6003: "TAG_MODULE",
    0x6004: "TAG_API",
    0x6005: "TAG_VENDOR",
    0x6006: "TAG_APP_NAME",
    0x6010: "TAG_COMMAND_LINE",
    0x6011: "TAG_COMPANY_NAME",
    0x6012: "TAG_PRODUCT_NAME",
    0x6013: "TAG_PRODUCT_VERSION",
    0x6014: "TAG_FILE_VERSION",
    0x6015: "TAG_ORIGINAL_FILENAME",
    0x6016: "TAG_INTERNAL_NAME",
    0x6017: "TAG_LEGAL_COPYRIGHT",
    
    # LIST Types
    0x7001: "TAG_DATABASE",
    0x7002: "TAG_LIBRARY",
    0x7003: "TAG_SHIM",
    0x7004: "TAG_PATCH",
    0x7005: "TAG_APP",
    0x7007: "TAG_EXE",
    0x7008: "TAG_MATCHING_FILE",
    0x7009: "TAG_SHIM_REF",
    0x700a: "TAG_PATCH_REF",
    0x700c: "TAG_LAYER",
    0x700d: "TAG_FILE",
    0x700e: "TAG_APPHELP",
    0x700f: "TAG_LINK",
    0x7010: "TAG_DATA",
    0x7011: "TAG_MSI_TRANSFORM",
    0x7012: "TAG_MSI_TRANSFORM_REF",
    0x7013: "TAG_MSI_PACKAGE",
    0x7014: "TAG_FLAG_REF",
    0x7015: "TAG_ACTION",
    0x7020: "TAG_TAGS",
    0x7801: "TAG_STRINGTABLE",
    0x7802: "TAG_INDEXES",
    
    # STRING Types
    0x8801: "TAG_STRINGTABLE_ITEM",
    
    # BINARY Types
    0x9001: "TAG_PATCH_BITS",
    0x9002: "TAG_FILE_BITS",
    0x9007: "TAG_DATABASE_ID",
    0x9008: "TAG_SHIM_TAGID_BINARY",
}


def format_guid(data):
    """Format 16-byte raw data as standard Windows Registry GUID format."""
    if len(data) == 16:
        try:
            parts = struct.unpack("<IHH8B", data)
            guid_str = f"{{{parts[0]:08X}-{parts[1]:04X}-{parts[2]:04X}-{parts[3]:02X}{parts[4]:02X}-{parts[5]:02X}{parts[6]:02X}{parts[7]:02X}{parts[8]:02X}{parts[9]:02X}{parts[10]:02X}}}"
            return guid_str
        except Exception:
            pass
    return data.hex()


def resolve_string(data, string_table_offset, ref_offset):
    """
    Resolve a string reference from the SDB String Table.
    Tries to locate the TAG_STRINGTABLE_ITEM (0x8801) at StringTable_Offset + ref_offset
    and decode its payload as null-terminated UTF-16LE.
    """
    if string_table_offset is None:
        return f"<StringRef 0x{ref_offset:x} (String Table Missing)>"
    
    target_offset = string_table_offset + ref_offset
    if target_offset + 2 > len(data):
        return f"<StringRef 0x{ref_offset:x} (Out of Bounds Offset: 0x{target_offset:x})>"
    
    tag_id = struct.unpack("<H", data[target_offset:target_offset+2])[0]
    
    # If it points to a TAG_STRINGTABLE_ITEM tag
    if tag_id == 0x8801:
        if target_offset + 6 > len(data):
            return f"<StringRef 0x{ref_offset:x} (Malformed String Header)>"
        str_size = struct.unpack("<I", data[target_offset+2:target_offset+6])[0]
        if target_offset + 6 + str_size > len(data):
            return f"<StringRef 0x{ref_offset:x} (Truncated String Data)>"
        str_bytes = data[target_offset+6 : target_offset+6+str_size]
    else:
        # Fallback: scan for double null-byte terminated UTF-16LE string directly
        str_bytes = bytearray()
        idx = target_offset
        while idx + 1 < len(data):
            char = data[idx:idx+2]
            if char == b"\x00\x00":
                break
            str_bytes.extend(char)
            idx += 2
        str_bytes = bytes(str_bytes)
        
    try:
        s = str_bytes.decode("utf-16-le", errors="replace")
        return s.rstrip("\x00")
    except Exception as e:
        return f"<StringRef 0x{ref_offset:x} Decode Error: {e}>"


def find_string_table_offset(data, start, end):
    """Recursively search the SDB structures to locate the absolute offset of the TAG_STRINGTABLE (0x7801)."""
    offset = start
    while offset + 2 <= end:
        tag_id = struct.unpack("<H", data[offset:offset+2])[0]
        if tag_id == 0:
            break
        
        tag_type = tag_id & 0xF000
        
        if tag_type in (0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000):
            header_size = 2
            if tag_type == 0x1000:
                data_size = 0
            elif tag_type == 0x2000:
                data_size = 1
            elif tag_type == 0x3000:
                data_size = 2
            elif tag_type in (0x4000, 0x6000):
                data_size = 4
            elif tag_type == 0x5000:
                data_size = 8
        elif tag_type in (0x7000, 0x8000, 0x9000):
            header_size = 6
            if offset + 6 > end:
                break
            data_size = struct.unpack("<I", data[offset+2:offset+6])[0]
        else:
            offset += 2
            continue
            
        if tag_id == 0x7801:
            return offset
            
        if tag_type == 0x7000:
            res = find_string_table_offset(data, offset + header_size, offset + header_size + data_size)
            if res is not None:
                return res
                
        offset += header_size + data_size
        
    return None


def parse_range(data, start, end, string_table_offset):
    """Recursively decode tags and their children within the specified byte range."""
    tags = []
    offset = start
    while offset + 2 <= end:
        tag_id = struct.unpack("<H", data[offset:offset+2])[0]
        if tag_id == 0:
            # Reached a zero padding or boundary
            break
            
        tag_type = tag_id & 0xF000
        
        # Calculate sizing parameters
        if tag_type in (0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000):
            header_size = 2
            if tag_type == 0x1000:
                data_size = 0
            elif tag_type == 0x2000:
                data_size = 1
            elif tag_type == 0x3000:
                data_size = 2
            elif tag_type in (0x4000, 0x6000):
                data_size = 4
            elif tag_type == 0x5000:
                data_size = 8
        elif tag_type in (0x7000, 0x8000, 0x9000):
            header_size = 6
            if offset + 6 > end:
                break
            data_size = struct.unpack("<I", data[offset+2:offset+6])[0]
        else:
            # Advance to prevent getting stuck on corrupt formats
            offset += 2
            continue
            
        total_size = header_size + data_size
        if offset + total_size > end:
            break
            
        val_start = offset + header_size
        val_end = val_start + data_size
        raw_val = data[val_start:val_end]
        
        # Decode values depending on type
        value = None
        if tag_type == 0x1000:
            value = None
        elif tag_type == 0x2000:
            value = raw_val[0]
        elif tag_type == 0x3000:
            value = struct.unpack("<H", raw_val)[0]
        elif tag_type == 0x4000:
            value = struct.unpack("<I", raw_val)[0]
        elif tag_type == 0x5000:
            value = struct.unpack("<Q", raw_val)[0]
        elif tag_type == 0x6000:
            ref_offset = struct.unpack("<I", raw_val)[0]
            value = resolve_string(data, string_table_offset, ref_offset)
        elif tag_type == 0x7000:
            # Parse nested list container
            value = parse_range(data, val_start, val_end, string_table_offset)
        elif tag_type == 0x8000:
            value = raw_val.decode("utf-16-le", errors="replace").rstrip("\x00")
        elif tag_type == 0x9000:
            if tag_id == 0x9007:  # Database ID
                value = format_guid(raw_val)
            else:
                value = raw_val.hex()
                
        tag_name = TAG_MAP.get(tag_id, f"TAG_UNKNOWN_0x{tag_id:04x}")
        
        tags.append({
            "tag_id": tag_id,
            "tag_hex": f"0x{tag_id:04x}",
            "tag_name": tag_name,
            "tag_type": tag_type,
            "tag_type_name": TYPE_NAMES.get(tag_type, "UNKNOWN"),
            "offset": offset,
            "data_size": data_size,
            "value": value
        })
        
        offset += total_size
        
    return tags


def print_tree(tags, indent=0):
    """Display the decoded tags in a beautiful, indented terminal tree layout."""
    for tag in tags:
        name = tag["tag_name"]
        hex_val = tag["tag_hex"]
        val = tag["value"]
        
        spacing = "  " * indent
        if isinstance(val, list):
            print(f"{spacing}[+] {name} ({hex_val}) [Size: {tag['data_size']} B]")
            print_tree(val, indent + 1)
        else:
            if val is None:
                val_str = "None"
            elif isinstance(val, int):
                val_str = f"{val} (0x{val:x})"
            else:
                val_str = str(val)
            print(f"{spacing}[-] {name} ({hex_val}): {val_str}")


def clean_for_json(tags):
    """Format parsed database tags into a simplified, web-friendly JSON serializable layout."""
    if not isinstance(tags, list):
        return tags
        
    cleaned = []
    for tag in tags:
        val = tag["value"]
        if isinstance(val, list):
            val = clean_for_json(val)
            
        cleaned.append({
            "tag_id": tag["tag_hex"],
            "tag_name": tag["tag_name"],
            "data_size": tag["data_size"],
            "value": val
        })
    return cleaned


def extract_summary(tags, results=None):
    """Forensically extract application names, associated executables, shims, patches, and criteria."""
    if results is None:
        results = []
        
    direct_exes = []
    
    def parse_exe_node(exe_tag, exe_list):
        exe_name = "Unknown Executable"
        shims = []
        patches = []
        matching_criteria = {}
        
        for exe_sub in exe_tag["value"]:
            es_id = exe_sub["tag_id"]
            es_val = exe_sub["value"]
            
            if es_id == 0x6001:  # TAG_NAME
                exe_name = es_val
            elif es_id == 0x7009:  # TAG_SHIM_REF
                s_name = "Unknown Shim"
                s_cmd = None
                for s_sub in es_val:
                    if s_sub["tag_id"] == 0x6001:
                        s_name = s_sub["value"]
                    elif s_sub["tag_id"] == 0x6010:  # TAG_COMMAND_LINE
                        s_cmd = s_sub["value"]
                shims.append({
                    "name": s_name,
                    "command_line": s_cmd
                })
            elif es_id == 0x700a:  # TAG_PATCH_REF
                p_name = "Unknown Patch"
                for p_sub in es_val:
                    if p_sub["tag_id"] == 0x6001:
                        p_name = p_sub["value"]
                patches.append(p_name)
            elif es_id == 0x7008:  # TAG_MATCHING_FILE
                for m_sub in es_val:
                    m_name = m_sub["tag_name"]
                    m_val = m_sub["value"]
                    if not isinstance(m_val, list):
                        matching_criteria[m_name] = m_val
                        
        exe_list.append({
            "exe_name": exe_name,
            "shims": shims,
            "patches": patches,
            "matching_criteria": matching_criteria
        })

    def traverse(tag_list):
        for tag in tag_list:
            tag_id = tag["tag_id"]
            val = tag["value"]
            
            if tag_id == 0x7005:  # TAG_APP
                app_name = "Unknown Application"
                vendor = "Unknown Vendor"
                exes = []
                
                for sub in val:
                    if sub["tag_id"] == 0x6001:  # TAG_NAME
                        app_name = sub["value"]
                    elif sub["tag_id"] == 0x6005:  # TAG_VENDOR
                        vendor = sub["value"]
                    elif sub["tag_id"] == 0x7007:  # TAG_EXE
                        exes.append(sub)
                        
                app_info = {
                    "app_name": app_name,
                    "vendor": vendor,
                    "executables": []
                }
                
                for exe_tag in exes:
                    parse_exe_node(exe_tag, app_info["executables"])
                    
                results.append(app_info)
                
            elif tag_id == 0x7007:  # Direct TAG_EXE (outside a TAG_APP container)
                parse_exe_node(tag, direct_exes)
                
            elif isinstance(val, list):
                traverse(val)

    traverse(tags)
    
    if direct_exes:
        results.append({
            "app_name": "Direct Database/Library Entries (No App Wrapper)",
            "vendor": "System Reference / Custom Driver",
            "executables": direct_exes
        })
        
    return results


def main():
    import io
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except (AttributeError, io.UnsupportedOperation):
        pass

    parser = argparse.ArgumentParser(
        description="Windows Shim Database (.sdb) Parser & Forensics Utility",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python sdb_parser.py --file C:\\Windows\\AppPatch\\sysmain.sdb --format summary
  python sdb_parser.py --file test.sdb --format json --output parsed.json
  python sdb_parser.py --file test.sdb --search "VirtualRegistry"
"""
    )
    parser.add_argument("-f", "--file", required=True, help="Path to the binary .sdb file to parse")
    parser.add_argument("--format", choices=["tree", "json", "summary"], default="summary",
                        help="Output format: 'tree' (indented tree), 'json' (simplified JSON tree), or 'summary' (DFIR compatibility configuration report)")
    parser.add_argument("-o", "--output", help="Save output directly to a file instead of stdout")
    parser.add_argument("-s", "--search", help="Case-insensitive filter to find specific application, executable, or shim names")
    
    args = parser.parse_args()
    
    if not os.path.exists(args.file):
        print(f"[-] Error: File not found: {args.file}", file=sys.stderr)
        sys.exit(1)
        
    try:
        with open(args.file, "rb") as f:
            file_bytes = f.read()
    except Exception as e:
        print(f"[-] Error reading file: {e}", file=sys.stderr)
        sys.exit(1)
        
    if len(file_bytes) < 12:
        print("[-] Error: File size is too small to be a valid SDB file (minimum 12 bytes header)", file=sys.stderr)
        sys.exit(1)
        
    # Read SDB 12-byte header
    major_ver, minor_ver, magic = struct.unpack("<II4s", file_bytes[0:12])
    
    if magic != b"sdbf":
        print(f"[-] Error: Invalid file magic! Expected 'sdbf' (0x66626473), got: {magic!r} ({magic.hex()})", file=sys.stderr)
        sys.exit(1)
        
    print(f"[*] Validated Shim Database: {args.file}")
    print(f"[*] Engine Major/Minor Version: {major_ver}.{minor_ver}")
    
    # Pass 1: Find String Table absolute offset
    string_table_offset = find_string_table_offset(file_bytes, 12, len(file_bytes))
    if string_table_offset is not None:
        print(f"[*] Located String Table: Absolute Offset 0x{string_table_offset:x}")
    else:
        print("[!] Warning: No TAG_STRINGTABLE (0x7801) was detected. StringReferences will not resolve!")
        
    # Pass 2: Full Parse of SDB hierarchy
    print("[*] Traversing database structures...")
    parsed_tags = parse_range(file_bytes, 12, len(file_bytes), string_table_offset)
    
    # Filter tags by search term if supplied
    search_term = args.search.lower() if args.search else None
    
    # Prepare the formatted output string
    out_content = ""
    
    if args.format == "json":
        cleaned = clean_for_json(parsed_tags)
        if search_term:
            # Filter the JSON tree if needed (very simple filter for string representation)
            cleaned = [item for item in cleaned if search_term in str(item).lower()]
        out_content = json.dumps(cleaned, indent=2)
    elif args.format == "tree":
        # Capture stdout for tree representation if we are outputting to a file, otherwise print immediately
        if args.output:
            import io
            old_stdout = sys.stdout
            sys.stdout = buffer = io.StringIO()
            print_tree(parsed_tags)
            sys.stdout = old_stdout
            out_content = buffer.getvalue()
        else:
            print_tree(parsed_tags)
    elif args.format == "summary":
        summary_data = extract_summary(parsed_tags)
        
        # Build human-readable forensic report
        report_lines = []
        report_lines.append("=" * 80)
        report_lines.append(f"                   SHIM DATABASE FORENSIC REPORT")
        report_lines.append("=" * 80)
        report_lines.append(f"Source SDB: {args.file}")
        report_lines.append(f"Engine Version: {major_ver}.{minor_ver}")
        report_lines.append(f"Total Applications Registered: {len(summary_data)}")
        report_lines.append("-" * 80)
        
        match_count = 0
        for app in summary_data:
            app_name = app["app_name"]
            vendor = app["vendor"]
            
            # Search filter check on application level
            if search_term and (search_term not in app_name.lower() and search_term not in vendor.lower()):
                # Check if any executables match the search term
                exe_match = False
                for exe in app["executables"]:
                    if (search_term in exe["exe_name"].lower() or 
                            any(search_term in s["name"].lower() or (s["command_line"] and search_term in s["command_line"].lower()) for s in exe["shims"]) or 
                            any(search_term in p.lower() for p in exe["patches"])):
                        exe_match = True
                        break
                if not exe_match:
                    continue
            
            match_count += 1
            report_lines.append(f"[App Name]  : {app_name}")
            report_lines.append(f"  Vendor    : {vendor}")
            
            for exe in app["executables"]:
                report_lines.append(f"  + Executable : {exe['exe_name']}")
                if exe["shims"]:
                    shim_strs = []
                    for s in exe["shims"]:
                        if s["command_line"]:
                            shim_strs.append(f"{s['name']} (Args: {s['command_line']})")
                        else:
                            shim_strs.append(s["name"])
                    report_lines.append(f"    - Shims Applied   : {', '.join(shim_strs)}")
                if exe["patches"]:
                    report_lines.append(f"    - Patches Applied : {', '.join(exe['patches'])}")
                if exe["matching_criteria"]:
                    report_lines.append("    - Matching Criteria:")
                    for prop, pval in exe["matching_criteria"].items():
                        report_lines.append(f"      * {prop}: {pval}")
            report_lines.append("-" * 80)
            
        if search_term:
            report_lines.append(f"[*] Filter applied for '{args.search}': Displaying {match_count} of {len(summary_data)} entries.")

        # Automated Security Observables Audit Engine
        security_alerts = []
        
        for app in summary_data:
            app_name = app["app_name"]
            for exe in app["executables"]:
                exe_name = exe["exe_name"]
                
                # Rule 1: High-Risk Shims
                for s in exe["shims"]:
                    shim_name = s["name"]
                    cmd_line = s["command_line"]
                    
                    if shim_name.lower() in ["injectdll", "redirectexe", "disablenx", "disableaslr", "forceadminaccess"]:
                        security_alerts.append(
                            f"[!] HIGH-RISK SHIM: '{shim_name}' applied to target '{exe_name}' in App '{app_name}'"
                        )
                        
                        # Rule 2: Suspicious path in Command Line Arguments (like InjectDll payload folders)
                        if cmd_line:
                            suspicious_paths = ["users\\public", "appdata\\local\\temp", "windows\\temp", "programdata", "\\temp\\"]
                            if any(sp in cmd_line.lower() for sp in suspicious_paths):
                                security_alerts.append(
                                    f"    [!] SUSPICIOUS PATH: Shim loads payload from user-writable location: '{cmd_line}'"
                                )
                
                # Rule 3: Memory Patches
                if exe["patches"]:
                    security_alerts.append(
                        f"[!] IN-MEMORY PATCH: '{exe_name}' has binary patches applied: {', '.join(exe['patches'])}"
                    )
                    
                # Rule 4: Weak Matching Criteria
                # If matching criteria only contains name (and nothing else), it is a weak match that can trigger too broadly
                non_name_criteria = [k for k in exe["matching_criteria"].keys() if k != "TAG_NAME"]
                if not non_name_criteria and exe["matching_criteria"]:
                    security_alerts.append(
                        f"[!] WEAK MATCHING CRITERIA: '{exe_name}' matches solely on filename. Missing file size, company name, or hash checks."
                    )
        
        # Append Audit findings if any exist
        report_lines.append("")
        report_lines.append("=" * 80)
        report_lines.append("                 AUTOMATED SECURITY OBSERVABLES AUDIT")
        report_lines.append("=" * 80)
        if security_alerts:
            report_lines.append(f"[*] Detected {len(security_alerts)} potential security warning(s):")
            report_lines.append("")
            for alert in security_alerts:
                report_lines.append(f"  {alert}")
        else:
            report_lines.append("[+] Audit complete. No high-risk shims, suspicious paths, or weak match indicators found.")
        report_lines.append("=" * 80)
            
        out_content = "\n".join(report_lines)
        if not args.output:
            print(out_content)
            
    if args.output and out_content:
        try:
            with open(args.output, "w", encoding="utf-8") as out_f:
                out_f.write(out_content)
            print(f"[+] Output successfully written to: {args.output}")
        except Exception as e:
            print(f"[-] Error writing output file: {e}", file=sys.stderr)


if __name__ == "__main__":
    main()
