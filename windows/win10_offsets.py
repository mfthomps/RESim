PROC_CREATE_INFO_OFFSET=None
PROG_NAME_OFFSET=None
# These are based on prior to 19041
# offset within ETHREAD of thread id
#THREAD_ID_OFFSET = 0x4e8
# using findThreadIDOffset
THREAD_ID_OFFSET = 0x640

# Select the block corresponding to your target Windows 10 build:

# could be 0x470; 0x488; 0x498 or 0x5e0
# --- Option A: Windows 10 v1607 to v1809 (Builds 14393 - 17763) ---
# offset within EPROCESS of thread head
THREAD_HEAD = 0x488
# offset within EPROCESS of count of active threads
ACTIVE_THREADS = 0x498
# offset within EPROCESS of PEB
PEB_ADDR = 0x3f8

# --- Option B: Windows 10 v2004 to v22H2 / Windows 11 (Builds 19041 - 22631) ---
# offset within EPROCESS of thread head
# THREAD_HEAD = 0x5e0
# offset within EPROCESS of count of active threads
# ACTIVE_THREADS = 0x5f0
# offset within EPROCESS of PEB
# PEB_ADDR = 0x550

# offset of head within ETHREAD
#THREAD_NEXT = 0x4e0
# Select the block corresponding to your target Windows 10 build for ETHREAD.ThreadListEntry:

# --- Option A: Windows 10 v1607 to v1809 (Builds 14393 - 17763) ---
# offset within ETHREAD of ThreadListEntry (Flink/Blink)
#THREAD_NEXT = 0x2f8  # or 0x428 depending on specific build minor
#
# --- Option B: Windows 10 v2004 to v22H2 / Windows 11 (Builds 19041 - 22631) ---
# offset within ETHREAD of ThreadListEntry (Flink/Blink)
#THREAD_NEXT = 0x538
#
# by testing
THREAD_NEXT = 0x6a8

THREAD_STATE = None
#
ts_pid = 0x2E0 
#ts_pid = 0x440 after 19041
ts_next = 0x2e8 
#ts_next = 0x448 after 19041
#ts_prev always right after ts_next
ts_prev = 0x2f8
ts_comm = 0x450 
#ts_comm = 0x5a8 after 19H1
# offset of user space page table base (cr3)
# TBD meltdown page table directories
page_table = 0x28
# offset of eprocess ptr in thread record
proc_ptr = 0x220
