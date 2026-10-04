savedcmd_rkdetect.mod := printf '%s\n'   main.o symbols.o baseline.o process.o | awk '!x[$$0]++ { print("./"$$0) }' > rkdetect.mod
