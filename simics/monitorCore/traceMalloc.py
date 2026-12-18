from simics import *
import resimUtils
import json
class TraceMalloc():
    def __init__(self, top, fun_mgr, context_manager, mem_utils, task_utils, cpu, cell, dataWatch, lgr, comm=None, trace_mgr=None, callback=None):
        self.fun_mgr = fun_mgr
        self.cell = cell
        self.cpu = cpu
        self.top = top
        self.context_manager = context_manager
        self.mem_utils = mem_utils
        self.task_utils = task_utils
        self.dataWatch = dataWatch
        self.lgr = lgr
        self.malloc_hap = []
        self.calloc_hap = []
        self.realloc_hap = []
        self.free_hap = []
        self.hap_set = [self.malloc_hap, self.calloc_hap, self.realloc_hap, self.free_hap]
        self.malloc_hap_ret = None
        self.malloc_list = []
        self.current_malloc = {}
        self.comm = comm
        self.trace_mgr = trace_mgr
        self.callback = callback
        # TBD should be able to pass target?
        self.word_size = self.top.getWordSize()
        self.setBreaks()

    class MallocRec():
        def __init__(self, fun, tid, size, cycle, realloc_ptr=None):
            self.fun = fun
            self.tid = tid
            self.size = size
            self.addr = None
            self.cycle = cycle
            self.realloc_ptr = realloc_ptr

    def stopTrace(self):
        self.lgr.debug('TraceMalloc stopTrace')
        for hap_list in self.hap_set:
            for hap in hap_list:
                self.context_manager.genDeleteHap(hap)
            hap_list = []
        if self.malloc_hap_ret is not None:
            self.context_manager.genDeleteHap(self.malloc_hap_ret)
            self.malloc_hap_ret = None

    def setOneBreak(self, fun, addr, hap):
        mybreak = self.context_manager.genBreakpoint(None, Sim_Break_Linear, Sim_Access_Execute, addr, 1, 0)
        retval = self.context_manager.genHapIndex("Core_Breakpoint_Memop", hap, fun, mybreak, fun)
        return retval

    def setBreaks(self):
        if self.fun_mgr is not None:
            malloc_fun_addr = self.fun_mgr.getFunEntry('malloc', word_size=self.word_size)
            if malloc_fun_addr is not None:
                addr_list = self.fun_mgr.getFunAddrs('malloc', 8)
                for addr in addr_list: 
                    self.malloc_hap.append(self.setOneBreak('malloc', addr, self.mallocHap))
                    self.lgr.debug('TraceMalloc set hap on address 0x%x' % addr)
                addr_list = self.fun_mgr.getFunAddrs('calloc', 8)
                for addr in addr_list: 
                    self.malloc_hap.append(self.setOneBreak('calloc', addr, self.callocHap))
                addr_list = self.fun_mgr.getFunAddrs('realloc', 8)
                for addr in addr_list: 
                    self.realloc_hap.append(self.setOneBreak('realloc', addr, self.reallocHap))
                addr_list = self.fun_mgr.getFunAddrs('free', 8)
                for addr in addr_list: 
                    self.free_hap.append(self.setOneBreak('free', addr, self.freeHap))
            else:
                self.lgr.error('TraceMalloc, address of malloc not found in idaFuns')
        else:
            self.lgr.warning('TraceMalloc no fun_mgr')
            print('TraceMalloc requested, no fun_mgr')

    def mallocHap(self, dumb, context, break_num, memory):
        if len(self.malloc_hap) > 0:
            dumb, comm, tid = self.task_utils.curThread() 
            self.lgr.debug('TraceMalloc mallocHap tid:%s' % tid)
            if self.comm is not None and self.comm != comm:
                return
            size, dumb1, dumb2, ret_addr = self.getCallParams() 
            #print('remove this')
            #SIM_break_simulation('ret_addr 0x%x size 0x%x' % (ret_addr, size))
            if not self.top.isLibc(ret_addr, target_cpu=self.cpu,other_ok=True): 
                if self.top.getSO(ret_addr, target_cpu=self.cpu) is not None:
                    malloc_rec = self.MallocRec('malloc', tid, size, self.cpu.cycles)
                    malloc_ret_break = self.context_manager.genBreakpoint(None, Sim_Break_Linear, Sim_Access_Execute, ret_addr, 1, 0)
                    self.malloc_hap_ret = self.context_manager.genHapIndex("Core_Breakpoint_Memop", self.mallocEndHap, malloc_rec, malloc_ret_break, 'malloc_end')
                else:
                    self.lgr.debug('TraceMalloc mallocHap getSO for ret_addr 0x%x is none.  cycle 0x%x' % (ret_addr, self.cpu.cycles))
            else:
                fun = self.fun_mgr.getFun(ret_addr)
                self.lgr.debug('TraceMalloc mallocHap ret_addr 0x%x is CLIB, skip it cycle 0x%x fun: %s' % (ret_addr, self.cpu.cycles, fun))

    def callocHap(self, dumb, context, break_num, memory):
        if len(self.calloc_hap) > 0:
            dumb, comm, tid = self.task_utils.curThread() 
            self.lgr.debug('TraceMalloc callocHap tid:%s' % tid)
            if self.comm is not None and self.comm != comm:
                return
            nmemb, size, dumb2, ret_addr = self.getCallParams() 
            if not self.top.isLibc(ret_addr, target_cpu=self.cpu, other_ok=True) and self.top.getSO(ret_addr, target_cpu=self.cpu) is not None:
                malloc_rec = self.MallocRec('calloc', tid, size, self.cpu.cycles)
                malloc_ret_break = self.context_manager.genBreakpoint(None, Sim_Break_Linear, Sim_Access_Execute, ret_addr, 1, 0)
                self.malloc_hap_ret = self.context_manager.genHapIndex("Core_Breakpoint_Memop", self.mallocEndHap, malloc_rec, malloc_ret_break, 'malloc_end')
            else:
                self.lgr.debug('TraceMalloc callocHap ret_addr 0x%x is CLIB, skip it cycle 0x%x' % (ret_addr, self.cpu.cycles))

    def reallocHap(self, dumb, context, break_num, memory):
        if len(self.realloc_hap) > 0:
            dumb, comm, tid = self.task_utils.curThread() 
            self.lgr.debug('TraceMalloc reallocHap tid:%s' % tid)
            ptr = None
            if self.comm is not None and self.comm != comm:
                return
            ptr, size, dumb1, ret_addr = self.getCallParams() 
            if not self.top.isLibc(ret_addr, target_cpu=self.cpu, other_ok=True) and self.top.getSO(ret_addr, target_cpu=self.cpu) is not None:
                malloc_rec = self.MallocRec('realloc', tid, size, self.cpu.cycles, realloc_ptr=ptr)
                malloc_ret_break = self.context_manager.genBreakpoint(None, Sim_Break_Linear, Sim_Access_Execute, ret_addr, 1, 0)
                self.malloc_hap_ret = self.context_manager.genHapIndex("Core_Breakpoint_Memop", self.mallocEndHap, malloc_rec, malloc_ret_break, 'malloc_end')
                if ptr in self.current_malloc:
                    del self.current_malloc[ptr] 
            else:
                self.lgr.debug('TraceMalloc mallocHap ret_addr 0x%x is CLIB, skip it cycle 0x%x' % (ret_addr, self.cpu.cycles))

    def freeHap(self, dumb, context, break_num, memory):
        if len(self.free_hap) > 0:
            dumb, comm, tid = self.task_utils.curThread() 
            #self.lgr.debug('TraceMalloc freeHap tid:%s cycle 0x%x' % (tid, self.cpu.cycles))
            addr, dumb1, dumb2, ret_addr = self.getCallParams() 
            if addr in self.current_malloc:
                del self.current_malloc[addr] 
                self.lgr.debug('TraceMalloc freeHap ********* freed 0x%x' % addr)
            else:
                self.lgr.debug('TraceMalloc freeHap add 0x%x not in current_malloc' % addr)
            #else:
            #    self.lgr.debug('TraceMalloc freeHap ret_addr 0x%x is CLIB, skip it cycle 0x%x' % (ret_addr, self.cpu.cycles))

    def mallocEndHap(self, malloc_rec, context, break_num, memory):
        if self.malloc_hap_ret is not None:
            dumb, comm, tid = self.task_utils.curThread() 
            self.lgr.debug('TraceMalloc mallocEndHap tid:%s ip 0x%x cycle 0x%x' % (tid, memory.logical_address, self.cpu.cycles))
            if self.cpu.architecture == 'arm':
                addr = self.mem_utils.getRegValue(self.cpu, 'r0') 
                #self.lgr.debug('malloc addr 0x%x' % addr)
            elif self.cpu.architecture == 'arm64':
                addr = self.mem_utils.getRegValue(self.cpu, 'x0') 
                #self.lgr.debug('malloc addr 0x%x' % addr)
            elif self.cpu.architecture == 'ppc32':
                addr = self.mem_utils.getRegValue(self.cpu, 'r3') 
                self.lgr.debug('TraceMalloc mallocEndHap addr 0x%x' % addr)
            else:
                addr = self.mem_utils.getRegValue(self.cpu, 'eax') 
                self.lgr.debug('TraceMalloc mallocEndHap addr 0x%x, size: %d' % (addr, malloc_rec.size))
            malloc_rec.addr = addr
            self.malloc_list.append(malloc_rec)
            self.current_malloc[addr] = malloc_rec
            self.context_manager.genDeleteHap(self.malloc_hap_ret)
            self.malloc_hap_ret = None
            self.dataWatch.recordMalloc(addr, malloc_rec.size)
            if self.trace_mgr is not None:
                if malloc_rec.realloc_ptr is not None:
                    msg = '%s 0x%x size 0x%x freed: 0x%x tid:%s (%s)' % (malloc_rec.fun, addr, malloc_rec.size, malloc_rec.realloc_ptr, tid, comm)
                else:
                    msg = '%s 0x%x size 0x%x tid:%s (%s)' % (malloc_rec.fun, addr, malloc_rec.size, tid, comm)
                self.trace_mgr.write(msg)
            if self.callback is not None:
                if malloc_rec.realloc_ptr is not None:
                    self.callback('realloc', addr, size=malloc_rec.size)
                else:
                    self.callback('malloc', addr, size=malloc_rec.size)

    def showList(self):
        for rec in self.malloc_list:
            print('%4s \t0x%x\t%d' % (rec.tid, rec.addr, rec.size))
        print('Current Malloc:')
        for addr in self.current_malloc:
            rec = self.current_malloc[addr] 
            print('Current: %4s \t0x%x\t%d' % (rec.tid, rec.addr, rec.size))

    def saveJson(self):
        jlist = []
        for addr in self.current_malloc:
            rec = self.current_malloc[addr] 
            jrec = {}
            jrec['tid'] = rec.tid
            jrec['addr'] = rec.addr
            jrec['size'] = rec.size
            jlist.append(jrec)
        with open('/tmp/alloc.json', 'w') as fh:
            fh.write(json.dumps(jlist))

    def getCallParams(self):
        sp = self.mem_utils.getRegValue(self.cpu, 'sp')
        param_sp = sp + self.word_size
        retval1, retval2, retval3 = resimUtils.getCallParams(param_sp, self.cpu, self.mem_utils, word_size=self.word_size, windows=self.top.isWindows())
        if self.cpu.architecture == 'arm':
            ret_addr = self.mem_utils.getRegValue(self.cpu, 'lr') 
        elif self.cpu.architecture == 'arm64':
            ret_addr = self.mem_utils.getRegValue(self.cpu, 'lr') 
        elif self.cpu.architecture == 'ppc32':
            ret_addr = self.mem_utils.getRegValue(self.cpu, 'lr') 
        else:
            ret_addr = self.mem_utils.readAppPtr(self.cpu, sp, size=self.word_size)

        return retval1, retval2, retval3, ret_addr

