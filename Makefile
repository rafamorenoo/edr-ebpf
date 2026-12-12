ARCH := $(shell uname -m | sed "s/x86_64/x86/;s/aarch64/arm64/")

edr: main.c reglas.h event.h exec.skel.h
	clang -g -O2 -Wall main.c -o edr -lbpf

vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

exec.bpf.o: exec.bpf.c event.h vmlinux.h
	clang -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -c $< -o $@

exec.skel.h: exec.bpf.o
	bpftool gen skeleton $< > $@

clean:
	rm -f edr *.o *.skel.h vmlinux.h
