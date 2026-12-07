import platform, shutil
try:
    import psutil
except ImportError:
    psutil = None

def host_metrics():
    lines = [f"النظام: {platform.platform()}"]
    if psutil:
        vm = psutil.virtual_memory()
        disk = psutil.disk_usage("/")
        lines += [
            f"CPU: {psutil.cpu_percent(interval=0.4)}%",
            f"RAM: {vm.percent}% ({vm.used // 1048576} / {vm.total // 1048576} MB)",
            f"التخزين: {disk.percent}% ({disk.free // 1073741824} GB متاح)",
        ]
    else:
        total, used, free = shutil.disk_usage("/")
        lines.append(f"التخزين المتاح: {free // 1073741824} GB")
        lines.append("ثبّت psutil لتفعيل قياسات CPU/RAM.")
    return "\n".join(lines)
