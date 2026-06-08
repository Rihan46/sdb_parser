# Windows Shim Database (SDB) Forensic Analysis Runbook

This runbook defines the standard operating procedures for identifying, extracting, parsing, and remediating Windows Shim Database (`.sdb`) persistence mechanisms during digital forensics and incident response (DFIR) investigations.

---

## 1. Discovery & Staging Phase

Before deep analysis begins, you must identify if any non-standard Shim Databases have been registered on the system.

### Step 1.1: Query Registry Registrations
Windows registers SDB paths and their unique GUIDs under specific registry paths. Run these PowerShell commands to check for custom databases:

*   **System-wide Registrations:**
    ```powershell
    Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB"
    ```
*   **User-specific Registrations:**
    ```powershell
    Get-ChildItem "HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB"
    ```

> [!NOTE]
> Record the **Subkey Name** (this is the Database GUID) and the **DatabasePath** value (points to the `.sdb` file location).

### Step 1.2: Check Target Directories
Windows automatically copies registered custom SDB files to the following directories. Collect any `.sdb` files found in these paths for analysis:
*   **32-bit & 64-bit Custom Custom Shims:**
    *   `C:\Windows\AppPatch\Custom\`
    *   `C:\Windows\AppPatch\Custom\Custom64\`

> [!WARNING]
> Unsigned SDB files found in the `Custom\` subdirectories are custom-installed and should be treated as highly suspicious. Legitimate Microsoft databases reside directly in `C:\Windows\AppPatch\`.

---

## 2. Binary Tag Reference Guide

When auditing raw trees or binary structures, focus on these critical tags:

| Tag Hex | Tag Name | Type | Forensic Focus |
| :--- | :--- | :--- | :--- |
| **`0x7009`** | `TAG_SHIM_REF` | LIST | Indicates a compatibility shim is applied. Check child `TAG_NAME` for shims like `InjectDll`, `RedirectEXE`, `DisableNX`, or `DisableASLR`. |
| **`0x700a`** | `TAG_PATCH_REF` | LIST | Indicates a dynamic, in-memory binary patch is applied. |
| **`0x9001`** | `TAG_PATCH_BITS` | BINARY | Contains the raw hex bytes applied to memory. Extract this to check for inline API hooks or payload shellcode. |
| **`0x6010`** | `TAG_COMMAND_LINE` | STRINGREF | Contains the arguments passed to the shim (e.g., target DLL paths for `InjectDll`). |
| **`0x7008`** | `TAG_MATCHING_FILE` | LIST | Contains the validation checklist (criteria) evaluated before launching the shim. |
| **`0x9007`** | `TAG_DATABASE_ID` | BINARY | Decodes to the database's unique 16-byte Registry GUID. |
| **`0x5001`** | `TAG_TIME` | QWORD | Decodes to the 64-bit Windows filetime SDB compilation timestamp. |

---

## 3. High-Interest Compatibility Shims Reference

When auditing `TAG_SHIM_REF` (`0x7009`) configurations, threat hunters and forensic analysts should refer to this quick reference of critical compatibility shims:

### Execution & Redirection Shims
*   **`InjectDll`**: Force-loads a specific DLL into the target process memory space.
*   **`RedirectEXE`**: Diverts the execution of a target program to run a different binary instead.
*   **`ShimExplorer`**: Hijacks Windows Explorer startup behaviors to inject custom code.
*   **`RedirectShortcut`**: Intercepts and redirects shortcut (.lnk) click actions.

### Privilege & Defense Evasion Shims
*   **`ForceAdminAccess`**: Fakes an administrator token so the app believes it has elevated privileges.
*   **`ElevateCreateProcess`**: Forces any child process launched by the target application to run as Administrator.
*   **`DisableNX`**: Disables Data Execution Prevention (DEP) to allow code execution in non-executable memory.
*   **`DisableASLR`**: Disables memory space randomization, making exploitation attempts reliable.

### Data & Registry Virtualization Shims
*   **`VirtualRegistry`**: Intercepts registry queries and redirects them to a sandboxed virtual registry.
*   **`VirtualizeDeleteFile`**: Prevents applications from permanently deleting specific system files by sandboxing the delete command.
*   **`CorrectFilePaths`**: Redirects old hardcoded file paths to modern standard Windows directories.

### Environment & Spoofing Shims
*   **`VersionLie` (e.g., `WinXPSp3VersionLie`)**: Spoofs the Windows operating system version reported to the target application.
*   **`AppNameLie`**: Spoofs the name and metadata of the launching application to bypass version check gates.

---

## 4. Analysis & Threat Identification Workflow

Once a target SDB is acquired, use the `sdb_parser.py` tool to perform structural analysis.

### Step 4.1: Run the Automated Audit (Triage)
Execute the parser in forensic summary mode to trigger the security observables scanning engine:
```powershell
python sdb_parser.py --file "C:\path\to\suspect.sdb" --format summary --output "report.txt"
```

### Step 4.2: Inspect the Security Audit Block
Audit the generated `report.txt` file for these three primary threat indicators:

1.  **High-Risk Shims Alert:**
    *   Look for `InjectDll` or `RedirectEXE` under `Shims Applied`.
2.  **Suspicious Path Alert:**
    *   Verify if `TAG_COMMAND_LINE` arguments point to user-writable staging folders (like `C:\Users\Public\`, `C:\ProgramData\`, or `\Temp\`).
3.  **Weak Matching Criteria Alert:**
    *   Verify if `Matching Criteria` only defines `TAG_NAME` (e.g. `calc.exe` or `*`) without validating `TAG_SIZE`, `TAG_CHECKSUM`, or `TAG_COMPANY_NAME`.

### Step 4.3: Map out execution timelines
*   Extract the `TAG_TIME` value using `--format tree`.
*   Convert this timestamp to standard UTC to place the compilation time on your master incident response timeline.

---

## 5. Remediation & Cleanup

If a malicious shim is identified, never simply delete the `.sdb` file from the disk, as this leaves orphaned system registration flags. Follow this structured remediation sequence:

### Step 5.1: Clean Unregistration
Unregister the database cleanly from the operating system's database using the unique **Database GUID** discovered during analysis:
```powershell
sdbinst.exe -u {DATABASE_GUID}
```
*This command cleanly unregisters the SDB from the registry database and automatically deletes the SDB file from the `AppPatch\Custom\` directory.*

### Step 5.2: Delete Leftover Registry Entries (If Orphaned)
If the uninstaller fails, manually remove the registry subkey containing the database GUID:
*   `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB\{DATABASE_GUID}`
*   `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom\{TARGET_EXE}`

### Step 5.3: Contain and Acquire the Dropped Payload
Locate the malicious DLL or redirected executable highlighted in the `TAG_COMMAND_LINE` argument.
1.  Isolate the host or freeze the payload file.
2.  Calculate its cryptographic hash (SHA-256) and submit it for malware analysis.
3.  Delete the payload file from disk.
