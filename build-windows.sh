#!/bin/sh
# Build bản Windows .exe từ Linux.
# Ưu tiên mingw-w64 (gcc-mingw-w64-x86-64). Không có mingw thì dùng
# zig cc nếu tìm thấy trong PATH hoặc biến môi trường ZIG=/path/to/zig.
# Cấu hình linker sinh vào .cargo/config.toml (đã gitignore, không commit).
set -e
cd "$(dirname "$0")"
mkdir -p .cargo target/tools
if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
  cat > .cargo/config.toml <<'CFG'
[target.x86_64-pc-windows-gnu]
linker = "x86_64-w64-mingw32-gcc"
CFG
else
  ZIG_BIN="${ZIG:-$(command -v zig || true)}"
  if [ -z "$ZIG_BIN" ]; then
    echo "Thiếu mingw-w64 và zig. Cài gcc-mingw-w64-x86-64, hoặc đặt ZIG=/duong/dan/zig." >&2
    exit 1
  fi
  # zig cc không tìm thấy import lib .a của crate windows/winapi khi rustc
  # truyền -Wl,-Bdynamic, và không có libmsvcrt/libgcc_eh kiểu mingw.
  # Wrapper bỏ các cờ/lib đó (zig tự cấp ucrt + compiler_rt), bổ sung
  # winlibs/libsynchronization.a (tạo từ synchronization.def) và
  # libgcc_eh.a (đặt LIBGCC_EH=/path/libgcc_eh.a hoặc để ở winlibs/).
  LIBGCC_EH="${LIBGCC_EH:-$PWD/winlibs/libgcc_eh.a}"
  if [ ! -f "$LIBGCC_EH" ]; then
    echo "Thiếu libgcc_eh.a cho đường zig. Cài mingw-w64 (khuyến nghị) hoặc đặt LIBGCC_EH=/path/libgcc_eh.a." >&2
    exit 1
  fi
  cat > target/tools/zig-cc.sh <<SH
#!/bin/sh
out=""
for a in "\$@"; do
  case "\$a" in
    -Wl,-Bdynamic|-Wl,-Bstatic|-nodefaultlibs|-lmsvcrt|-lgcc_eh|-lgcc|-lmingwex|-lmingw32|-l:libpthread.a) ;;
    *) out="\$out
\$a" ;;
  esac
done
IFS='
'
set -- \$out
exec "$ZIG_BIN" cc -target x86_64-windows-gnu -L"$PWD/winlibs" "\$@" "$LIBGCC_EH"
SH
  chmod +x target/tools/zig-cc.sh
  cat > .cargo/config.toml <<CFG
[target.x86_64-pc-windows-gnu]
linker = "$PWD/target/tools/zig-cc.sh"
CFG
  if [ ! -f winlibs/libsynchronization.a ]; then
    "$ZIG_BIN" dlltool -d winlibs/synchronization.def -l winlibs/libsynchronization.a -m i386:x86-64
  fi
  cat > target/tools/x86_64-w64-mingw32-dlltool <<SH
#!/bin/sh
exec "$ZIG_BIN" dlltool "\$@"
SH
  chmod +x target/tools/x86_64-w64-mingw32-dlltool
  export PATH="$PWD/target/tools:$PATH"
fi
cargo build --release --target x86_64-pc-windows-gnu
ls -lh target/x86_64-pc-windows-gnu/release/*.exe
