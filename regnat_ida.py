"""
regnat for IDA: inspect candidate JNI tables in Android ARM64 libraries

"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

import ida_bytes
import ida_funcs
import ida_ida
import ida_idaapi
import ida_kernwin
import ida_name
import ida_segment
import ida_typeinf
import idautils
import idc

from regnat import __version__, core, jni
from regnat.core import Symbol

ACTION_RUN = "regnat:run"


class IdaMemory:
    """
    memory protocol implementation
    """
    def is_mapped(self, addr: int) -> bool:
        if ida_segment.getseg(addr) is not None and ida_bytes.is_loaded(addr):
            return True
        else:
            return False

    def is_code(self, addr: int) -> bool:
        flags = ida_bytes.get_flags(addr)
        if ida_bytes.is_code(flags):
            return True
        if ida_bytes.is_strlit(flags):
            return False
        seg = ida_segment.getseg(addr)
        if seg is None or not seg.perm & ida_segment.SEGPERM_EXEC:
            return False
        if ida_segment.get_segm_class(seg) != "CODE":
            return False

        raw = self.read_cstr(addr, 64)
        if (raw is not None and len(raw) >= 2
                and all(0x20 <= byte_value < 0x7F for byte_value in raw)):
            return False
        else:
            return True

    def read_u64(self, addr: int) -> int | None:
        if not (ida_bytes.is_loaded(addr) and ida_bytes.is_loaded(addr + 7)):
            return None
        return ida_bytes.get_qword(addr)

    def read_cstr(self, addr: int, limit: int = 512) -> bytes | None:
        seg = ida_segment.getseg(addr)
        if seg is None:
            return None
        read_size = min(limit, seg.end_ea - addr)
        raw = ida_bytes.get_bytes(addr, read_size)
        if not raw:
            return None
        end = raw.find(b"\0")
        if end == -1:
            return None
        else:
            return raw[:end]

    def data_ranges(self):
        for start in idautils.Segments():
            seg = ida_segment.getseg(start)
            if seg.perm & ida_segment.SEGPERM_EXEC or ida_segment.get_segm_class(seg) == "BSS":
                continue
            yield seg.start_ea, seg.end_ea


def _symbols() -> list[Symbol]:
    """
    JNI export names and addresses from IDA
    for find_exports
    """
    seen: dict[int, Symbol] = {}
    for _idx, _ord, ea, name in idautils.Entries():
        if name and name.startswith("Java_"):
            if ea not in seen:
                seen[ea] = Symbol(name, ea)
    return list(seen.values())


# https://android.googlesource.com/platform/libnativehelper/%2B/HEAD/include_jni/jni.h#132
def _ensure_jni_types() -> bool:
    """ make sure IDA knows JNI types """
    
    native_method_type = ida_typeinf.tinfo_t()
    if native_method_type.get_named_type(None, "JNINativeMethod"):
        return True
    # arm64 type lib
    ida_typeinf.add_til("android_arm64", ida_typeinf.ADDTIL_DEFAULT)
    return native_method_type.get_named_type(None, "JNINativeMethod")


def _is_auto_name(ea: int) -> bool:
    """ rename auto name? """

    flags = ida_bytes.get_flags(ea)
    if not ida_bytes.has_user_name(flags):
        return True
    elif ida_name.get_name(ea).startswith(("sub_", "nullsub_", "j_")):
        return True
    else:
        return False


def analyze():
    return core.analyze(IdaMemory(), _symbols())


def annotate(tables, methods) -> dict:
    """ rename functions and comments """

    stats = {"renamed": 0, "typed": 0, "kept_name": 0, "type_failed": 0, "tables_typed": 0}
    have_types = _ensure_jni_types()

    for native_method in methods:
        ea = native_method.impl
        if ida_funcs.get_func(ea) is None:
            ida_funcs.add_func(ea) # create func
        name = native_method.ida_name()
        if native_method.source == "export" or not _is_auto_name(ea):
            stats["kept_name"] += 1
            name = ida_name.get_name(ea)
        elif ida_name.set_name(ea, name, ida_name.SN_NOWARN | ida_name.SN_NOCHECK | ida_name.SN_FORCE):
            stats["renamed"] += 1
            name = ida_name.get_name(ea)
        if have_types and native_method.signature:
            # c prototype for applying types
            try:
                decl = jni.c_prototype(name, native_method.signature)
            except jni.SignatureError:
                decl = None
            if decl and idc.SetType(ea, decl):
                stats["typed"] += 1
            else:
                stats["type_failed"] += 1
        if native_method.source == "table":
            where = f"candidate table {native_method.table:#x}[{native_method.index}]"
        else:
            where = "static export"
        function_info = ida_funcs.get_func(ea)
        if function_info is not None:
            ida_funcs.set_func_cmt(function_info, f"Regnat: {native_method.java}\n{where}", True)

    # candidate arrays
    for table in tables:
        label = f"jni_methods_{table.addr:x}"
        ida_bytes.del_items(table.addr, ida_bytes.DELIT_SIMPLE, core.ENTRY_SIZE * len(table.methods))
        if have_types and idc.SetType(table.addr, f"JNINativeMethod [{len(table.methods)}];"):
            stats["tables_typed"] += 1
        if _is_auto_name(table.addr):
            ida_name.set_name(table.addr, label, ida_name.SN_NOWARN | ida_name.SN_FORCE)

    onload = ida_name.get_name_ea(idc.BADADDR, "JNI_OnLoad")
    if have_types and onload != idc.BADADDR:
        idc.SetType(onload, "jint __fastcall JNI_OnLoad(JavaVM *vm, void *reserved);")

    return stats


def run(ui: bool = True):
    tables, methods = analyze()
    stats = annotate(tables, methods)
    _report(methods, stats)
    if ui and methods:
        ResultsChooser(methods).Show()
    return methods, stats


def _report(methods, stats) -> None:
    """ output window """
    
    print(f"[Regnat {__version__}] {len(methods)} JNI candidate(s)/export(s): "
          f"{stats['renamed']} renamed, {stats['typed']} typed, {stats['tables_typed']} table(s) typed")
    for native_method in methods:
        print(f"  {native_method.impl:#x}  {native_method.java}")

# https://python.docs.hex-rays.com/classida__kernwin_1_1_choose.html
class ResultsChooser(ida_kernwin.Choose):
    """ result table tab in IDA """

    def __init__(self, methods):
        super().__init__(
            "Regnat: JNI natives",
            [["Address", 12 | ida_kernwin.Choose.CHCOL_HEX],
             ["Java method", 60 | ida_kernwin.Choose.CHCOL_PLAIN],
             ["Signature", 30 | ida_kernwin.Choose.CHCOL_PLAIN],
             ["Source", 20 | ida_kernwin.Choose.CHCOL_PLAIN]],
            flags=ida_kernwin.Choose.CH_RESTORE,
        )
        self.items = []
        for native_method in methods:
            if native_method.signature:
                signature = native_method.signature
            else:
                signature = "?"

            if native_method.source == "export":
                source = "export"
            else:
                source = f"candidate {native_method.table:#x}"

            self.items.append([
                f"{native_method.impl:#x}", native_method.java, signature, source
            ])
        self.eas = [native_method.impl for native_method in methods]

    def OnGetSize(self):
        return len(self.items)

    def OnGetLine(self, row_index):
        return self.items[row_index]

    def OnSelectLine(self, row_index):
        ida_kernwin.jumpto(self.eas[row_index])
        return (ida_kernwin.Choose.NOTHING_CHANGED, )


class _Handler(ida_kernwin.action_handler_t):
    def activate(self, ctx):
        try:
            run()
        except Exception as error: 
            ida_kernwin.warning(f"Regnat failed: {error}")
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_ALWAYS


class RegnatPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_KEEP
    comment = "Find candidate JNI tables and Java_ exports"
    help = "Names and types JNI candidates in Android ARM64 libraries"
    wanted_name = "Regnat"
    wanted_hotkey = ""

    def init(self):
        if ida_ida.inf_get_procname().lower() != "arm" or not ida_ida.inf_is_64bit():
            return ida_idaapi.PLUGIN_SKIP
        ida_kernwin.register_action(ida_kernwin.action_desc_t(
            ACTION_RUN, "Regnat: scan JNI candidates", _Handler(), "Ctrl-Alt-J"))
        ida_kernwin.attach_action_to_menu("Edit/Plugins/", ACTION_RUN, ida_kernwin.SETMENU_APP)
        return ida_idaapi.PLUGIN_KEEP

    def run(self, arg):
        run()

    def term(self):
        ida_kernwin.unregister_action(ACTION_RUN)


def PLUGIN_ENTRY():
    return RegnatPlugin()
