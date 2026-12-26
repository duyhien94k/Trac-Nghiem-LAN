#!/bin/sh
out=""
for a in "$@"; do
  case "$a" in
    -Wl,-Bdynamic|-Wl,-Bstatic|-nodefaultlibs|-lmsvcrt|-lgcc_eh|-lgcc|-lmingwex|-lmingw32|-l:libpthread.a) ;;
    *) out="$out
$a" ;;
  esac
done
IFS='
'
set -- $out
exec zig cc -target x86_64-windows-gnu -L"$PWD/winlibs" "$@" "$PWD/winlibs/libgcc_eh.a"
