""" find candidate JNI tables and exports in memory """

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Protocol

from . import jni

""" 

assuming its something like

struct JNINativeMethod 
{ 
    char *name; 
    char *signature; 
    void *fnPtr; 
}

"""

ENTRY_SIZE = 24 # 8 byte ptrs


class Memory(Protocol):
    """ memory interface for the scanner """
    
    def is_mapped(self, addr: int) -> bool:
        ...
    def is_code(self, addr: int) -> bool:
        ...
    def read_u64(self, addr: int) -> int | None:
        ...
    def read_cstr(self, addr: int, limit: int = 512) -> bytes | None:
        ...
    def data_ranges(self) -> Iterable[tuple[int, int]]:
        """ ranges to search """
        
        ...


@dataclass(frozen=True)
class Symbol:
    """ readonly """
    
    name: str
    value: int


@dataclass
class NativeMethod:
    """ actual discovery obj"""
    
    method: str                     # method name
    signature: str | None           # JNI signature when known
    impl: int                       # implementation address
    cls: str | None = None          # class name
    source: str = ""                # candidate array table oor export
    table: int | None = None        # start address of the JNINativeMethod table address(candidate table)
    index: int | None = None        # entry index into the table
    symbol: str | None = None       # full exported name

    @property
    def java(self) -> str:
        """ readable native method description """
        
        # no descriptor / Java_exported methods
        if self.signature is None:
            if self.cls:
                owner = self.cls.replace("/", ".") + "."
            else:
                owner = ""
            args = "?"
            if self.symbol:
                parsed_export = jni.parse_native_symbol(self.symbol)
            else:
                parsed_export = None
            if parsed_export and parsed_export.arg_sig is not None:
                try:
                    params, _ = jni.parse_signature(f"({parsed_export.arg_sig})V")
                    args = ", ".join(
                        jni.java_type(parameter_descriptor) for parameter_descriptor in params
                    )
                except jni.SignatureError:
                    pass
                return f"native ? {owner}{self.method}({args})"
            return f"native {owner}{self.method}(?)"
        
        # got a descriptor
        return jni.java_declaration(self.cls, self.method, self.signature)

    def ida_name(self) -> str:
        """ method name inside IDA """
        
        if self.symbol:
            return self.symbol
        else:
            return f"jni_{jni.mangle(self.method)}_{self.impl:x}"

@dataclass
class Table:
    """ for each candidate run JNINativeMethods entries """
    
    addr: int
    methods: list[NativeMethod] = field(default_factory=list) # list() 


"""
cache = {
    0x3000: "decrypt",
    0x4000: "(II)I",
    0xDEAD: None,
}
"""

def _string(mem: Memory, ptr: int, cache: dict) -> str | None:
    """ 
    JNINativeMethod table discovery 
    decodes method names and signatures
    """

    if ptr in cache:
        return cache[ptr]
    decoded_string = None
    # no cache so we have to try decoding the memory
    if ptr and mem.is_mapped(ptr) and not mem.is_code(ptr):
        raw = mem.read_cstr(ptr, 512)
        if raw:
            try:
                decoded_string = raw.decode("utf-8")
            except UnicodeDecodeError:
                decoded_string = None
    cache[ptr] = decoded_string
    return decoded_string


def _entry(mem: Memory, addr: int, cache: dict) -> tuple[str, str, int] | None:
    """
    checks for potential table entry (24 bytes) at a given address
    """
    
    name_ptr = mem.read_u64(addr)
    signature_ptr = mem.read_u64(addr + 8)
    function_ptr = mem.read_u64(addr + 16)
    if name_ptr is None or signature_ptr is None or function_ptr is None:
        return None
    if not mem.is_code(function_ptr) or function_ptr & 3:
        return None # not aligned
    name = _string(mem, name_ptr, cache)
    if name is None or not jni.is_valid_method_name(name):
        return None
    sig = _string(mem, signature_ptr, cache)
    if sig is None or not jni.is_valid_signature(sig):
        return None
    return name, sig, function_ptr


def find_tables(mem: Memory) -> list[Table]:
    """ scans every 8-byte slot of nonexecutable memory for JNINativeMethods """
    
    cache: dict[int, str | None] = {}
    tables: list[Table] = []

    for start, end in mem.data_ranges():
        addr = (start + 7) & ~7 # round start address to an 8-byte boundary
        while addr + ENTRY_SIZE <= end:
            candidate_entry = _entry(mem, addr, cache) # ("add", "(II)I", 0xcafebabe)
            if candidate_entry is None:
                addr += 8 # try next slot
                continue
            current_table = Table(addr)
            entry_index = 0
            while candidate_entry is not None:
                name, sig, fn = candidate_entry
                current_table.methods.append(NativeMethod(
                    name, sig, fn, source="table", table=current_table.addr, index=entry_index
                ))
                entry_index += 1
                next_entry_addr = addr + ENTRY_SIZE * entry_index
                if next_entry_addr + ENTRY_SIZE <= end:
                    candidate_entry = _entry(mem, next_entry_addr, cache)
                else:
                    candidate_entry = None
            tables.append(current_table)
            addr += ENTRY_SIZE * entry_index
    return tables



def find_exports(symbols: Iterable[Symbol]) -> list[NativeMethod]:
    """ 
    JNI functions exporterd thru Java_ names
    """
   
    out = []
    for symbol in symbols:
        # skips names that dont begin with "Java_"
        if not symbol.name.startswith("Java_"):
            continue
        parsed_export = jni.parse_native_symbol(symbol.name)
        if parsed_export is None:
            continue
      
        out.append(NativeMethod(parsed_export.method, None, symbol.value, cls=parsed_export.cls, source="export",
                                symbol=symbol.name))
    return out


def _method_sort_key(native_method: NativeMethod) -> tuple[str, str, int]:
    if native_method.cls:
        class_name = native_method.cls
    else:
        class_name = "~"
    return class_name, native_method.method, native_method.impl


def analyze(mem: Memory, symbols: Iterable[Symbol] = ()) -> tuple[list[Table], list[NativeMethod]]:
    """ return consecutive candidate table runs and decoded JNI methods """
   
    tables = find_tables(mem)
    methods = [method for table in tables for method in table.methods]
    methods += find_exports(symbols)
    methods.sort(key=_method_sort_key)
    return tables, methods
