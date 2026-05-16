import ctypes
from ctypes import wintypes
import time
import psutil

TARGET_PROCESS = "RobloxPlayerBeta.exe"
TARGET_HANDLE_SUBSTRING = "ROBLOX_singletonEvent"

# Win32 Constants
SystemExtendedHandleInformation = 64
STATUS_INFO_LENGTH_MISMATCH     = 0xC0000004
PROCESS_DUP_HANDLE              = 0x0040
DUPLICATE_CLOSE_SOURCE          = 0x00000001
DUPLICATE_SAME_ACCESS           = 0x00000002
ObjectNameInformation           = 1

kernel32 = ctypes.windll.kernel32
ntdll    = ctypes.windll.ntdll

# --- Fix return/arg types so ctypes never truncates 64-bit values ---
HANDLE = ctypes.c_void_p   # wintypes.HANDLE is 32-bit; c_void_p is pointer-sized

kernel32.OpenProcess.restype        = HANDLE
kernel32.OpenProcess.argtypes       = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.GetCurrentProcess.restype  = HANDLE
kernel32.GetCurrentProcess.argtypes = []
kernel32.DuplicateHandle.restype    = wintypes.BOOL
kernel32.DuplicateHandle.argtypes   = [
    HANDLE, HANDLE, HANDLE, ctypes.POINTER(HANDLE),
    wintypes.DWORD, wintypes.BOOL, wintypes.DWORD,
]
kernel32.CloseHandle.restype        = wintypes.BOOL
kernel32.CloseHandle.argtypes       = [HANDLE]
ntdll.NtQuerySystemInformation.restype = ctypes.c_ulong
ntdll.NtQueryObject.restype            = ctypes.c_ulong
ntdll.NtQueryObject.argtypes           = [
    ctypes.c_void_p, ctypes.c_ulong,
    ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong),
]


# On 64-bit Windows, UniqueProcessId and HandleValue are ULONG_PTR (8 bytes).
# Using c_ulong (4 bytes) misaligns the struct and makes the PID compare fail.
class SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX(ctypes.Structure):
    _fields_ = [
        ("Object",                ctypes.c_size_t),   # PVOID  → pointer-sized
        ("UniqueProcessId",       ctypes.c_size_t),   # ULONG_PTR
        ("HandleValue",           ctypes.c_size_t),   # ULONG_PTR
        ("GrantedAccess",         ctypes.c_ulong),
        ("CreatorBackTraceIndex", ctypes.c_ushort),
        ("ObjectTypeIndex",       ctypes.c_ushort),
        ("HandleAttributes",      ctypes.c_ulong),
        ("Reserved",              ctypes.c_ulong),
    ]

class UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length",        ctypes.c_ushort),
        ("MaximumLength", ctypes.c_ushort),
        ("Buffer",        ctypes.c_wchar_p),
    ]

class OBJECT_NAME_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Name", UNICODE_STRING),
    ]


def get_all_handles():
    """Return (handle_array, backing_buffer).  Keep the buffer alive."""
    buf_size = 0x200000
    while True:
        buf     = ctypes.create_string_buffer(buf_size)
        ret_len = ctypes.c_ulong(0)
        status  = ntdll.NtQuerySystemInformation(
            SystemExtendedHandleInformation,
            buf, buf_size,
            ctypes.byref(ret_len),
        )
        if status == STATUS_INFO_LENGTH_MISMATCH:
            buf_size = ret_len.value + 0x10000
            continue
        if status != 0:
            raise RuntimeError(f"NtQuerySystemInformation failed: {status:#010x}")
        break

    count = ctypes.c_size_t.from_buffer(buf).value  # NumberOfHandles is pointer-sized

    class _ARRAY(ctypes.Structure):
        _fields_ = [
            ("NumberOfHandles", ctypes.c_size_t),
            ("Reserved",        ctypes.c_size_t),
            ("Handles",         SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX * count),
        ]

    return ctypes.cast(buf, ctypes.POINTER(_ARRAY)).contents.Handles, buf


def query_handle_name(handle_value):
    """Query the NT object name of an already-duplicated handle."""
    buf_size = 0x1000
    buf      = ctypes.create_string_buffer(buf_size)
    ret_len  = ctypes.c_ulong(0)
    status   = ntdll.NtQueryObject(
        handle_value,
        ObjectNameInformation,
        buf, buf_size,
        ctypes.byref(ret_len),
    )
    if status != 0:
        return None
    info = ctypes.cast(buf, ctypes.POINTER(OBJECT_NAME_INFORMATION)).contents
    return info.Name.Buffer if info.Name.Buffer else None


def zap_singleton_handle(pid):
    h_proc = kernel32.OpenProcess(PROCESS_DUP_HANDLE, False, pid)
    if not h_proc:
        print(f"[-] OpenProcess failed for PID {pid} (error {kernel32.GetLastError()})")
        return False

    try:
        handles, _buf = get_all_handles()
    except RuntimeError as e:
        print(f"[-] {e}")
        kernel32.CloseHandle(h_proc)
        return False

    current_proc = kernel32.GetCurrentProcess()
    success      = False

    for entry in handles:
        # UniqueProcessId is now c_size_t — compare as plain ints
        if entry.UniqueProcessId != pid:
            continue

        # Duplicate into our process so we can call NtQueryObject on it
        dup = HANDLE()
        if not kernel32.DuplicateHandle(
            h_proc, entry.HandleValue,
            current_proc, ctypes.byref(dup),
            0, False, DUPLICATE_SAME_ACCESS,
        ):
            continue

        name = query_handle_name(dup)
        kernel32.CloseHandle(dup)

        if not name or TARGET_HANDLE_SUBSTRING not in name:
            continue

        print(f"[+] Found: {name}")

        # DUPLICATE_CLOSE_SOURCE tells the kernel to close the handle in the
        # source process (Roblox).  We immediately discard the copy we receive.
        sink = HANDLE()
        ok   = kernel32.DuplicateHandle(
            h_proc, entry.HandleValue,
            current_proc, ctypes.byref(sink),
            0, False, DUPLICATE_CLOSE_SOURCE,
        )
        if ok:
            kernel32.CloseHandle(sink)
            print("[+] ROBLOX_singletonEvent closed successfully.")
            success = True
        else:
            print(f"[-] Close-source DuplicateHandle failed (error {kernel32.GetLastError()})")
        break

    kernel32.CloseHandle(h_proc)
    return success


def find_roblox_pid():
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            if proc.info["name"] and \
               proc.info["name"].lower() == TARGET_PROCESS.lower():
                return proc.info["pid"]
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return None


def main():
    if not ctypes.windll.shell32.IsUserAnAdmin():
        print("ERROR: Run this script as Administrator.")
        return

    print("[*] Waiting for Roblox to launch...")

    while True:
        pid = find_roblox_pid()
        if pid:
            print(f"[*] Roblox found (PID {pid}). Waiting 2 s for event to initialise...")
            time.sleep(2.0)
            if zap_singleton_handle(pid):
                print("[*] Done. Exiting.")
            else:
                print("[-] Handle not found — try increasing the sleep delay.")
            return   # always exit after one attempt
        time.sleep(0.5)


if __name__ == "__main__":
    main()