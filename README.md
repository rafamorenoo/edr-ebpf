# EDR para Linux con eBPF (en desarrollo)

Agente que captura en el kernel la ejecución de procesos y las conexiones TCP salientes, y alerta de comportamientos sospechosos.

## Primera detección

Un programa ejecutado desde /tmp, /var/tmp o /dev/shm que abre una conexión genera una alerta. El mismo programa en /usr/bin no.

![Alerta del EDR](alerta.png)

## Reglas

Las detecciones se definen en reglas.txt, sin recompilar. Incluidas: conexión desde directorio temporal y shell abierta por python3.

## Cómo ejecutarlo (Ubuntu 26.04)

    sudo apt update
    sudo apt install clang make libbpf-dev bpftool
    make
    sudo ./edr

Para probar la alerta, en otra terminal:

    cp /usr/bin/curl /tmp/curl
    /tmp/curl https://example.com

## Limitaciones

- Solo conexiones TCP salientes (no UDP ni acceso a ficheros).
- Los argumentos se cortan a 256 bytes.
- Un proceso muy corto lanzado con ruta relativa puede escaparse.
- Si el programa se copia a otra carpeta, la regla no lo detecta.
- Un fork sin exec no hereda la marca.
- Las reglas comparan la ruta como texto: una regla para /bin/sh no detecta /usr/bin/sh.
- Las reglas solo miran el padre directo, no la cadena completa de procesos.
