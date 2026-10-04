savedcmd_rkdetect.o := ld -m elf_x86_64 -z noexecstack --no-warn-rwx-segments   -r -o rkdetect.o @rkdetect.mod  ; /usr/lib/modules/7.2.8-zen1-2-zen/build/tools/objtool/objtool --hacks=jump_label --hacks=noinstr --hacks=skylake --ibt --prefix=16 --orc --retpoline --rethunk --sls --static-call --uaccess  --link  --module rkdetect.o

rkdetect.o: $(wildcard /usr/lib/modules/7.2.8-zen1-2-zen/build/tools/objtool/objtool)
