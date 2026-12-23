
import re

def getCmpFlags(op1_str, op2_str, width, cpu, mem_utils, decode, reg_values, lgr):
    """
    Evaluates an x86 'cmp' instruction and returns a list of set EFLAGS strings
    (["CF", "PF", "AF", "ZF", "SF", "OF"]), or None if an operand is invalid.
    """

    def is_scalar(op: str) -> bool:
        try:
            int(op, 0)
            return True
        except ValueError:
            try:
                int(op, 16)
                return True
            except ValueError:
                return False

    # Validate both operands using isReg(op) and scalar check
    if not (decode.isReg(op1_str) or is_scalar(op1_str)):
        return None
    if not (decode.isReg(op2_str) or is_scalar(op2_str)):
        return None

    mask = (1 << width) - 1
    sign_bit = 1 << (width - 1)

    val1 = decode.getValue(op1_str, cpu, mem_utils, lgr, reg_values=reg_values) & mask
    val2 = decode.getValue(op2_str, cpu, mem_utils, lgr, reg_values=reg_values) & mask
    lgr.debug('getCmpFlags op1 %s val1 0x%x op2 %s val2 0x%x' % (op1_str, val1, op2_str, val2))

    diff = (val1 - val2) & mask
    flags = []

    if val1 < val2:
        flags.append("CF")
    if bin(diff & 0xFF).count('1') % 2 == 0:
        flags.append("PF")
    if (val1 & 0x0F) < (val2 & 0x0F):
        flags.append("AF")
    if diff == 0:
        flags.append("ZF")
    if diff & sign_bit:
        flags.append("SF")

    sign1 = bool(val1 & sign_bit)
    sign2 = bool(val2 & sign_bit)
    sign_res = bool(diff & sign_bit)
    if (sign1 != sign2) and (sign1 != sign_res):
        flags.append("OF")

    return flags

import re

def getNextEIP(flags: list[str], instruction: str, inst_len: int, eip: int) -> int | None:
    """
    Evaluates an x86 conditional/unconditional jump instruction given a list of set EFLAGS.
    Returns the target address if taken, or (eip + inst_len) if not taken.
    Returns None if the mnemonic is unrecognized or the target is not a constant scalar.
    """
    match = re.match(r'^\s*([a-zA-Z]+)\s+(.+?)\s*$', instruction)
    if not match:
        return None

    mnemonic = match.group(1).lower()
    target_str = match.group(2)

    # Strip optional near/short qualifiers if present (e.g., "ja short 0x401020")
    target_str = re.sub(r'^(?:short|near|far)\s+', '', target_str, flags=re.IGNORECASE).strip()

    try:
        target = int(target_str, 0)
    except ValueError:
        return None

    f = {flag.upper() for flag in flags}
    cf = "CF" in f
    pf = "PF" in f
    zf = "ZF" in f
    sf = "SF" in f
    of = "OF" in f

    # Standard x86 Jcc condition table (Intel SDM Vol. 2)
    conditions = {
        "jmp":   True,
        "jo":    of,
        "jno":   not of,
        "jb":    cf,
        "jc":    cf,
        "jnae":  cf,
        "jnb":   not cf,
        "jnc":   not cf,
        "jae":   not cf,
        "jz":    zf,
        "je":    zf,
        "jnz":   not zf,
        "jne":   not zf,
        "jbe":   cf or zf,
        "jna":   cf or zf,
        "jnbe":  not cf and not zf,
        "ja":    not cf and not zf,
        "js":    sf,
        "jns":   not sf,
        "jp":    pf,
        "jpe":   pf,
        "jnp":   not pf,
        "jpo":   not pf,
        "jl":    sf != of,
        "jnge":  sf != of,
        "jnl":   sf == of,
        "jge":   sf == of,
        "jle":   zf or (sf != of),
        "jng":   zf or (sf != of),
        "jnle":  not zf and (sf == of),
        "jg":    not zf and (sf == of),
    }

    if mnemonic not in conditions:
        return None

    return target if conditions[mnemonic] else (eip + inst_len)
