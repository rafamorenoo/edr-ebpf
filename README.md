# EDR con eBPF - Fase 3: primera detección (ejecución desde directorio temporal con conexión saliente)

Ubuntu 24.04:

    sudo apt update
    sudo apt install clang make libbpf-dev bpftool
    make
    sudo ./edr

En otra terminal ejecuta `ls -la` o `curl example.com`. Ctrl+C para salir.
