def isRead(msg):
    msg_low = msg.lower()
    if 'readfile' in msg_low or 'recv' in msg_low or 'recv_datagram' in msg_low:
        retval = True
    else:
        retval = False
    return retval

def findFileOffset(data_dict, address, cycle):
    """
    Finds the absolute offset into a file for data that ends up in a given address 
    at a given cycle by tracing copy events backwards to a file-read call, and then 
    calculating cumulative read sizes for that file descriptor.

    Parameters:
    - data_dict (dict): The dictionary parsed from the JSON file containing log "marks".
    - address (int): The memory address to trace.
    - cycle (int): The cycle value from which to start the backward trace.

    Returns:
    - int: The absolute offset into the file, or None if not found.
    """
    #marks = data_dict['marks']
    marks = data_dict
    
    # 1. Locate the starting index (entry whose cycle is just less than the given cycle)
    start_idx = -1
    for idx, mark in enumerate(marks):
        if mark['cycle'] < cycle:
            start_idx = idx
        else:
            break
            
    if start_idx == -1:
        return None
        
    curr_addr = address
    matching_fd = None
    matching_call_idx = -1
    offset_in_buffer = -1
    
    # 2. Trace backwards to find the copy source and the matching file read 'call'
    for idx in range(start_idx, -1, -1):
        mark = marks[idx]
        mark_type = mark['mark_type']
        
        if mark_type == 'copy':
            dest = mark['dest']
            src = mark['src']
            length = mark.get('length', 1)
            
            # If our tracked address falls within the destination range, trace it back to source
            if dest <= curr_addr < dest + length:
                offset = curr_addr - dest
                curr_addr = src + offset
                print('set curr_addr to 0x%x' % curr_addr)
                
        elif mark_type == 'call':
            if 'fd' in mark and mark['fd'] is not None and isRead(mark['msg']):
                recv_addr = mark['recv_addr']
                length = mark.get('length', 0)
                
                # Check if the tracked address maps to this specific read buffer
                if recv_addr <= curr_addr < recv_addr + length:
                    matching_fd = mark['fd']
                    matching_call_idx = idx
                    offset_in_buffer = curr_addr - recv_addr
                    print('set curr_addr 0x%x recv_addr 0x%x offset_in_buffer 0x%x' % (curr_addr, recv_addr, offset_in_buffer))
                    break  # Stop tracing backwards once the origin read is found
                    
    # If no matching file read was found, return None
    if matching_fd is None:
        return None
        
    # 3. Calculate cumulative offset by summing lengths of all previous reads for this FD
    cumulative_bytes_read = 0
    for idx in range(matching_call_idx):
        mark = marks[idx]
        if mark['mark_type'] == 'call' and 'fd' in mark and mark['fd'] == matching_fd and isRead(mark['msg']):
            cumulative_bytes_read += mark.get('length', 0)
            print('cumulative now 0x%x' % cumulative_bytes_read)
            print('\t'+mark['msg'])
            
    # Absolute File Offset = Bytes read in previous operations + Offset within the current buffer
    return cumulative_bytes_read + offset_in_buffer

