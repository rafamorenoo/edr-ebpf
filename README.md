# EDR con eBPF - Fase 2: procesos y conexiones TCP salientes

Ubuntu 24.04:

    sudo apt update
    sudo apt install clang make libbpf-dev bpftool
    make
    sudo ./edr

En otra terminal ejecuta `ls -la` o `curl example.com`. Ctrl+C para salir.
