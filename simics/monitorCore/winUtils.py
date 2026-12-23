def getCxxThrown(top, cpu, mem_utils, word_size, lgr):
    '''
    Assuming we are at the entry of _CxxThrowException,
    return (type_name, message, caller_ret_addr).
    Handles both 32-bit (WoW64) and 64-bit apps on 64-bit Windows.
    '''
    if word_size == 8:
        exc_obj = mem_utils.getRegValue(cpu, 'rcx')
        throw_info = mem_utils.getRegValue(cpu, 'rdx')
    else:
        # At entry of _CxxThrowException: [esp] is return addr, args are at +4 and +8
        esp = mem_utils.getRegValue(cpu, 'esp')
        exc_obj = mem_utils.readAppPtr(cpu, esp + 4, size=4)
        throw_info = mem_utils.readAppPtr(cpu, esp + 8, size=4)

    if not throw_info:
        lgr.debug('getCxxThrown: pThrowInfo is NULL (rethrow)')
        return None, None, None

    type_name = None
    msg = None
    caller_ret_addr = None

    # 1. Extract the RTTI Type Name from pThrowInfo (may fail if .rdata page isn't paged in)
    try:
        if word_size == 8:
            img_base = top.getSOStart(throw_info)
            if img_base:
                cta_rva = mem_utils.readWord32(cpu, throw_info + 0x0C)
                cta_addr = img_base + cta_rva
                ct_rva = mem_utils.readWord32(cpu, cta_addr + 0x04)
                ct_addr = img_base + ct_rva
                td_rva = mem_utils.readWord32(cpu, ct_addr + 0x04)
                td_addr = img_base + td_rva
                type_name = mem_utils.readString(cpu, td_addr + 0x10, 256)
        else:
            cta_addr = mem_utils.readAppPtr(cpu, throw_info + 0x0C, size=4)
            if cta_addr:
                ct_addr = mem_utils.readAppPtr(cpu, cta_addr + 0x04, size=4)
                td_addr = mem_utils.readAppPtr(cpu, ct_addr + 0x04, size=4)
                type_name = mem_utils.readString(cpu, td_addr + 0x08, 256)
    except Exception as e:
        lgr.debug(f'getCxxThrown: Failed reading RTTI type name: {e}')

    # 2. Extract the Exception Message (assuming std::exception layout)
    if exc_obj:
        try:
            what_ptr = mem_utils.readAppPtr(cpu, exc_obj + word_size, size=word_size)
            if what_ptr:
                msg = mem_utils.readString(cpu, what_ptr, 512)
        except Exception as e:
            lgr.debug(f'getCxxThrown: Failed reading exception message: {e}')

    # 3. If "bad cast", unwind the throw-helper frame to get the caller's return address
    if msg == 'bad cast':
        try:
            if word_size == 4:
                # Standard x86 EBP frame in throw-helper (like FUN_10019ff0):
                # EBP points to saved EBP; [EBP + 4] holds the caller's return address.
                ebp = mem_utils.getRegValue(cpu, 'ebp')
                if ebp:
                    caller_ret_addr = mem_utils.readAppPtr(cpu, ebp + 4, size=4)
            else:
                # At entry of _CxxThrowException on x64:
                # [RSP] is return addr into __scrt_throw_std_bad_cast (+0x08),
                # which allocated 0x28 bytes -> caller's return addr is at [RSP + 0x30].
                rsp = mem_utils.getRegValue(cpu, 'rsp')
                if rsp:
                    caller_ret_addr = mem_utils.readAppPtr(cpu, rsp + 0x30, size=8)
        except Exception as e:
            lgr.debug(f'getCxxThrown: Failed reading bad cast caller return address: {e}')

    if caller_ret_addr:
        lgr.debug(f'getCxxThrown: Type={type_name}, Msg={msg}, CallerRet=0x{caller_ret_addr:x}')
    else:
        lgr.debug(f'getCxxThrown: Type={type_name}, Msg={msg}')

    #return type_name, msg, caller_ret_addr
    retval = ''
    if type_name is not None:
        retval = type_name+' '
    retval = retval + msg
    if caller_ret_addr is not None:
        retval = retval + ' ret_addr 0x%x' % caller_ret_addr
    return retval
