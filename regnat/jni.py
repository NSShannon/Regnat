"""
JNI signatures, names and C prototypes
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# primitive types
_PRIM = {
    "Z": "jboolean", "B": "jbyte", "C": "jchar", "S": "jshort",
    "I": "jint", "J": "jlong", "F": "jfloat", "D": "jdouble", "V": "void",
}

# primitive arrays
_PRIM_ARRAY = {
    "Z": "jbooleanArray", "B": "jbyteArray", "C": "jcharArray", "S": "jshortArray",
    "I": "jintArray", "J": "jlongArray", "F": "jfloatArray", "D": "jdoubleArray",
}

# jave specific typenames
_SPECIAL_OBJ = {
    "java/lang/String": "jstring",
    "java/lang/Class": "jclass",
    "java/lang/Throwable": "jthrowable",
}


class SignatureError(ValueError):
    """ exception for invalid descriptors """
    pass


def _parse_type(sig: str, cursor: int, allow_void: bool) -> tuple[str, int]:
    """ 
    where types in the signature end 
    parse one field descriptor starting at sig[cursor] 
    """
    
    start = cursor
    if cursor >= len(sig):
        raise SignatureError("truncated signature")
    dims = 0
    while cursor < len(sig) and sig[cursor] == "[":
        dims += 1
        cursor += 1
    if dims > 255:
        raise SignatureError("too many array dimensions")
    if cursor >= len(sig):
        raise SignatureError("truncated array type")
    type_code = sig[cursor]
    if type_code == "L":
        end = sig.find(";", cursor)
        if end == -1 or end == cursor + 1:
            raise SignatureError("bad class type")
        name = sig[cursor + 1:end]
        if not is_valid_class_name(name):
            raise SignatureError(f"bad class name {name!r}")
        cursor = end + 1
    elif type_code in _PRIM:
        if type_code == "V" and (dims or not allow_void):
            raise SignatureError("void in wrong position")
        cursor += 1
    else:
        raise SignatureError(f"bad type char {type_code!r}")
    return sig[start:cursor], cursor


def parse_signature(sig: str) -> tuple[list[str], str]:
    """ 
    for splitting a method descritpor into its argument and return descriptor / types
    
    I[BLjava/lang/String;)V -> (['I', '[B', 'Ljava/lang/String;'], 'V')
    """

    if not sig.startswith("("):
        raise SignatureError("signature must start with '('")
    cursor, params = 1, []
    while True:
        if cursor >= len(sig):
            raise SignatureError("missing ')'")
        if sig[cursor] == ")":
            break
        parameter_descriptor, cursor = _parse_type(sig, cursor, allow_void=False)
        params.append(parameter_descriptor)
    ret, cursor = _parse_type(sig, cursor + 1, allow_void=True)
    if cursor != len(sig):
        raise SignatureError("trailing characters")
    return params, ret


def is_valid_signature(sig: str) -> bool:
    try:
        parse_signature(sig)
        return True
    except SignatureError:
        return False


def c_type(desc: str) -> str:
    """ 
    converts type descriptor into the corresponding JNI C type name 
    I -> jint
    """

    if desc.startswith("["):
        inner = desc[1:]
        if inner in _PRIM_ARRAY:
            return _PRIM_ARRAY[inner]
        else:
            return "jobjectArray"
    if desc.startswith("L"):
        class_name = desc[1:-1]
        if class_name in _SPECIAL_OBJ:
            return _SPECIAL_OBJ[class_name]
        else:
            return "jobject"
    return _PRIM[desc]


def java_type(desc: str) -> str:
    """ 
    JNI field descriptor to Java source for display 
    [B --> 'byte[]'
    Ljava/lang/String -> java.lang.String
    """
    dims = len(desc) - len(desc.lstrip("["))
    base = desc[dims:]
    if base.startswith("L"):
        name = base[1:-1].replace("/", ".")
    else:
        name = {"Z": "boolean", "B": "byte", "C": "char", "S": "short", "I": "int",
                "J": "long", "F": "float", "D": "double", "V": "void"}[base]
    return name + "[]" * dims



_METHOD_NAME_RE = re.compile(r"[^\s.;\[/<>()\x00-\x1f\x7f]{1,256}")
_CLASS_NAME_RE = re.compile(r"[^\s.;\[/()\x00-\x1f\x7f]+(/[^\s.;\[/()\x00-\x1f\x7f]+)*")


def is_valid_method_name(name: str) -> bool:
    if _METHOD_NAME_RE.fullmatch(name) is None:
        return False
    elif name.isdigit():
        return False
    else:
        return True


def is_valid_class_name(name: str) -> bool:
    if _CLASS_NAME_RE.fullmatch(name):
        return True
    else:
        return False


def mangle(name: str) -> str:
    """ 
    so IDA can function names
    encode text using JNI naming
    com/example/Demo to com_example_Demo
    """
    out = []
    for ch in name:
        if ch == "/":
            out.append("_")
        elif ch == "_":
            out.append("_1")
        elif ch == ";":
            out.append("_2")
        elif ch == "[":
            out.append("_3")
        elif ch.isascii() and ch.isalnum():
            out.append(ch)
        else:
            out.append("_0%04x" % ord(ch))
    return "".join(out)


def native_symbol(cls: str, method: str, sig: str | None = None) -> str:
    """
    building a JNI export from a class name 
   
   ("com/example/Demo", "add") --> Java_com_example_Demo_add
    """
    name = f"Java_{mangle(cls)}_{mangle(method)}"
    if sig is not None:
        args = sig[1:sig.index(")")]
        name += "__" + mangle(args)
    return name


def _unmangle_segments(mangled_name: str) -> list[str]:
    """
    recover java classes and method names from encoded export name

    decode JNI escapes ad splits
    ("com_example_Demo_compute_1sum") -> ["com", "example", "Demo", "compute_sum"]
    """
    segs, cur, cursor = [], [], 0
    while cursor < len(mangled_name):
        ch = mangled_name[cursor]
        if ch != "_":
            cur.append(ch)
            cursor += 1
            continue
        if cursor + 1 < len(mangled_name):
            nxt = mangled_name[cursor + 1]
        else:
            nxt = ""
        if (nxt == "0" and cursor + 6 <= len(mangled_name)
                and re.fullmatch(r"[0-9a-fA-F]{4}", mangled_name[cursor + 2:cursor + 6])):
            cur.append(chr(int(mangled_name[cursor + 2:cursor + 6], 16)))
            cursor += 6
        elif nxt == "1":
            cur.append("_")
            cursor += 2
        elif nxt == "2":
            cur.append(";")
            cursor += 2
        elif nxt == "3":
            cur.append("[")
            cursor += 2
        else:
            segs.append("".join(cur))
            cur = []
            cursor += 1
    segs.append("".join(cur))
    return segs


@dataclass(frozen=True)
class ExportName:
    cls: str            # class internal name "com/bruh/demo67"
    method: str         # "add"
    arg_sig: str | None # "II"


def parse_native_symbol(symbol_name: str) -> ExportName | None:
    """decode a Java_ export into its class method and argument types """
    if not symbol_name.startswith("Java_"):
        return None
    encoded_name = symbol_name[len("Java_"):]


    #underscore can also be a separator
    argument_separator = None
    cursor = 0
    while cursor + 1 < len(encoded_name):
        if encoded_name[cursor] != "_":
            cursor += 1
            continue

        next_character = encoded_name[cursor + 1]
        if next_character == "_":
            character_after_pair = encoded_name[cursor + 2:cursor + 3]
            if character_after_pair not in ("0", "1", "2", "3"):
                argument_separator = cursor
                break

            # second underscore escapes
            cursor += 1
            continue

        if next_character in ("0", "1", "2", "3"):
            cursor += 2  
        else:
            cursor += 1 

    if argument_separator is None:
        encoded_class_and_method = encoded_name
        encoded_arguments = None
    else:
        encoded_class_and_method = encoded_name[:argument_separator]
        encoded_arguments = encoded_name[argument_separator + 2:]

    name_components = _unmangle_segments(encoded_class_and_method)
    if len(name_components) < 2 or any(not component for component in name_components):
        return None

    class_name = "/".join(name_components[:-1])
    method_name = name_components[-1]

    # no argument
    argument_signature = None
    if encoded_arguments is not None:
        argument_components = _unmangle_segments(encoded_arguments)
        argument_signature = "/".join(argument_components)

    return ExportName(
        cls=class_name,
        method=method_name,
        arg_sig=argument_signature,
    )


def c_prototype(func_name: str, sig: str) -> str:
    """
    C prototype from JNI for IDA
    for idc.SetType 
    stuff like
    jstring __fastcall jni_decrypt_664(JNIEnv *env, jobject thiz, jbyteArray a1, jint a2);
    from
    c_prototype("jni_decrypt_664", "([BI)Ljava/lang/String;")
    """

    params, ret = parse_signature(sig)
    # implicit JNI arguments
    args = ["JNIEnv *env", "jobject thiz"] 
    args += [
        f"{c_type(parameter_descriptor)} a{parameter_index}"
        for parameter_index, parameter_descriptor in enumerate(params, 1)
    ]
    return f"{c_type(ret)} __fastcall {func_name}({', '.join(args)});"


def java_declaration(cls: str | None, method: str, sig: str) -> str:
    """ 
    java style description for comments
    """
    
    params, ret = parse_signature(sig)
    if cls:
        owner = cls.replace("/", ".") + "."
    else:
        owner = ""
    return (
        f"native {java_type(ret)} {owner}{method}("
        f"{', '.join(java_type(parameter_descriptor) for parameter_descriptor in params)})"
    )
