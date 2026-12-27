"""CPU time and peak memory of a tool and everything it starts, from Windows job objects (no extra package)."""
import ctypes
import os

_MB = 1024 * 1024


class _Basic(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", ctypes.c_uint32), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", ctypes.c_uint32),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", ctypes.c_uint32), ("SchedulingClass", ctypes.c_uint32)]


class _Extended(ctypes.Structure):
    _fields_ = [("Basic", _Basic), ("IoInfo", ctypes.c_uint64 * 6), ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t)]


class _Accounting(ctypes.Structure):
    _fields_ = [("TotalUserTime", ctypes.c_int64), ("TotalKernelTime", ctypes.c_int64),
                ("ThisPeriodTotalUserTime", ctypes.c_int64), ("ThisPeriodTotalKernelTime", ctypes.c_int64),
                ("TotalPageFaultCount", ctypes.c_uint32), ("TotalProcesses", ctypes.c_uint32),
                ("ActiveProcesses", ctypes.c_uint32), ("TotalTerminatedProcesses", ctypes.c_uint32)]


class Meter:
    """Follow a started process and its children. usage() is {} when measuring is not possible."""

    def __init__(self, process):
        self.job = None
        if os.name != "nt":
            return
        self.kernel = kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateJobObjectW.restype = ctypes.c_void_p
        kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        kernel.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        kernel.QueryInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
        kernel.CloseHandle.argtypes = [ctypes.c_void_p]
        job = kernel.CreateJobObjectW(None, None)
        if job and kernel.AssignProcessToJobObject(job, int(process._handle)):
            self.job = job
        elif job:
            kernel.CloseHandle(job)

    def usage(self):
        if not self.job:
            return {}
        memory, times = _Extended(), _Accounting()
        query = self.kernel.QueryInformationJobObject
        done = (query(self.job, 9, ctypes.byref(memory), ctypes.sizeof(memory), None)
                and query(self.job, 1, ctypes.byref(times), ctypes.sizeof(times), None))
        self.kernel.CloseHandle(self.job)
        self.job = None
        if not done:
            return {}
        return {"cpu_seconds": round((times.TotalUserTime + times.TotalKernelTime) / 1e7, 2),
                "peak_memory_mb": round(memory.PeakJobMemoryUsed / _MB, 1)}
