#!/bin/sh
# Build ban Windows .exe tu Linux.
# Uu tien mingw-w64 neu co (gcc-mingw-w64-x86-64); khong co thi thu zig cc.
set -e
export PATH="$HOME/.cargo/bin:$HOME/workspace/tools/zig:$PATH"
cd "$(dirname "$0")"
mkdir -p .cargo
if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
  cat > .cargo/config.toml << 'CFG'
[target.x86_64-pc-windows-gnu]
linker = "x86_64-w64-mingw32-gcc"
CFG
else
  cat > .cargo/config.toml << 'CFG'
[target.x86_64-pc-windows-gnu]
linker = "zig-cc.cmd"
CFG
  # zig cc khong tim thay import lib .a cua crate windows/winapi khi rustc
  # truyen -Wl,-Bdynamic, va khong co libmsvcrt/libgcc_eh kieu mingw.
  # Wrapper bo cac co/lib do (zig tu cap ucrt + compiler_rt), bo sung
  # winlibs/libsynchronization.a (tao tu synchronization.def) va
  # winlibs/libgcc_eh.a (lay tu gcc-mingw-w64) cho _Unwind_*.
  cat > zig-cc.cmd << 'SH'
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
SH
  chmod +x zig-cc.cmd
  if [ ! -f winlibs/libsynchronization.a ]; then
    zig dlltool -d winlibs/synchronization.def -l winlibs/libsynchronization.a -m i386:x86-64
  fi
  # Mot so crate (parking_lot_core) goi dlltool cua mingw de tao import lib.
  cat > x86_64-w64-mingw32-dlltool << 'SH'
#!/bin/sh
exec zig dlltool "$@"
SH
  chmod +x x86_64-w64-mingw32-dlltool
  export PATH="$PWD:$PATH"
fi
cargo build --release --target x86_64-pc-windows-gnu
ls -lh target/x86_64-pc-windows-gnu/release/*.exe
