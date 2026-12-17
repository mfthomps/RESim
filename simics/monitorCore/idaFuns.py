import os
import json
import clibFuns
def rmPrefix(fun):
    if fun.startswith('.'):
        fun = fun[1:]
    for pre in clibFuns.mem_prefixes:
        if fun.startswith(pre):
            fun = fun[len(pre):]
    #if fun.startswith('_'):
    #    fun = fun[1:]
    return fun

class FileAddrs():
    ''' per library struct, largely for optimization '''
    def __init__(self, fname, word_size):
        self.fname = fname
        self.start = None
        self.end = None
        self.fun_list = []
        self.word_size = word_size

class IDAFuns():

    def __init__(self, path, lgr, offset=0, image_base=None):
        ''' self.funs primary dict key is the address of the function per initial IDA/ghidra analysis adjusted by the load address & offset '''
        self.funs = {}
        self.lgr = lgr
        self.offset = offset
        self.did_paths = []
        self.have_funs_for = []
        self.lgr.debug('IDAFuns for path %s offset 0x%x' % (path, offset))
        self.mangle = {}
        self.unwind = {}
        self.fun_cache = None
        # functions within a library, keyed by lib path
        self.fname_addrs = {}
        self.recent_fname_addrs = []
        # optimization
        self.last_fail_addr = 0
        self.max_group_addr = 0
        if path.endswith('funs'):
            mpath = path[:-4]+'mangle' 
            if os.path.isfile(mpath):
               with open(mpath) as fh:
                   mangle_file = json.load(fh)
                   lgr.debug('Loaded mangle from %s' % mpath)
                   for m in mangle_file:
                       fun = rmPrefix(m)
                       self.mangle[fun] = mangle_file[m]
            else:
                lgr.debug('idaFuns init no mangle file at %s' % mpath)
            upath = path[:-4]+'unwind' 
            if os.path.isfile(upath):
               with open(upath) as fh:
                   self.unwind = json.load(fh)
                   lgr.debug('Loaded unwind from %s' % upath)
            else:
                #lgr.debug('no unwind file at %s' % upath)
                pass
            mpath = path[:-4]+'meta' 
            if os.path.isfile(mpath):
               with open(mpath) as fh:
                   meta = json.load(fh)
                   meta_image_base = meta['image_base']
                   if image_base is not None:
                       delta = image_base - meta_image_base
                       offset = offset + delta
                       self.lgr.debug('idaFuns meta_image_base 0x%x from header 0x%x delta 0x%x new offset 0x%x' % (meta_image_base, image_base, delta, offset))
                   else:
                       self.lgr.debug('idaFuns sees meta_image_base 0x%x but no image base passed in' % meta_image_base)
            else:
                self.lgr.debug('idaFuns no meta file at %s' % mpath)

        if os.path.isfile(path):
            filename = os.path.basename(path[:-5])
            this_file_addrs = FileAddrs(filename, None)
            with open(path) as fh:
                jfuns = json.load(fh)
                self.lgr.debug('idaFuns read funs from %s, offset is 0x%x' % (path, offset))
                tmp_list = list(jfuns.keys())
                for sfun in sorted(tmp_list):
                    fun_addr = int(sfun)
                    fun_rec = jfuns[sfun]
                    fun_name = fun_rec['name']
                    if fun_name.startswith('__imp__'):
                        fun_name = fun_name[7:]
                    fun_name = rmPrefix(fun_name)
                    adjusted = fun_addr + offset
                    #self.lgr.debug('\tidaFuns adjusted fun_addr is 0x%x' % adjusted)
                    fun = adjusted
                    if fun_name in self.mangle:
                        #lgr.debug('****************** %s in mangle as %s' % (fun_name, self.mangle[fun_name]))
                        demangled = self.mangle[fun_name]
                        fun_name = rmPrefix(demangled)
                        fun_rec['name'] = fun_name
                        #lgr.debug('demangled function name for 0x%x changed to %s' % (fun, fun_name))
                    if 'ranges' in fun_rec:
                        for frange in fun_rec['ranges']:
                            frange['start'] = frange['start'] + offset 
                            frange['end'] = frange['end'] + offset 
                            if this_file_addrs.start is None:
                                this_file_addrs.start = frange['start']
                            this_file_addrs.end = frange['end']
                    else:
                        fun_rec['start'] = adjusted
                        fun_rec['end'] = fun_rec['end'] + offset
                        if this_file_addrs.start is None:
                            this_file_addrs.start = adjusted
                            this_file_addrs.end = fun_rec['end']
                        elif fun_rec['end'] > this_file_addrs.end:
                            this_file_addrs.end = fun_rec['end']
                    this_file_addrs.fun_list.append(fun)
                    
                    ''' index by load address to avoid collisions '''
                    self.funs[fun] = fun_rec
                self.did_paths.append(path[:-5])
                if this_file_addrs.start is not None:
                    self.fname_addrs[filename] = this_file_addrs
                    self.lgr.debug('idaFuns done loaded fname_addrs for %s' % filename)
                else:
                    self.lgr.debug('idaFuns done but this_file_addrs.start is None')
        self.lgr.debug('idaFuns loaded %d funs' % len(self.funs))

    def getFunPath(self, path):
        if path is None:
            return None
        if path.endswith('.funs'):
            fun_path = path
        else:
            fun_path = path+'.funs'
        if not os.path.isfile(fun_path):
            ''' No functions file, check for symbolic links '''
            #self.lgr.debug('is link? %s' % path)
            if os.path.islink(path):
                actual = os.path.join(os.path.dirname(path), os.readlink(path))
                #self.lgr.debug('actual  %s' % actual)
                fun_path = actual+'.funs'
        return fun_path
            
    def add(self, path, offset, image_base=None, word_size=None):
        self.lgr.debug('idaFuns add path %s offset 0x%x word_size %s' % (path, offset, word_size))
        if path is None or path in self.did_paths or path[:-5] in self.did_paths:
            return
        else:
            self.did_paths.append(path)
        funfile = self.getFunPath(path)
        self.lgr.debug('idaFuns add path %s funfile %s' % (path, funfile))

        add_mangle = []
        mpath = funfile[:-4]+'mangle' 
        if os.path.isfile(mpath):
           with open(mpath) as fh:
               add_mangle = json.load(fh)
               for m in add_mangle:
                   fun = rmPrefix(m)
                   if fun not in self.mangle:
                       self.mangle[fun] = add_mangle[m]
               self.lgr.debug('Loaded additional mangle from %s' % mpath)
        else:
            self.lgr.debug('idaFuns add no mangle file at %s' % mpath)
        mpath = funfile[:-4]+'meta' 
        if os.path.isfile(mpath):
           with open(mpath) as fh:
               meta = json.load(fh)
               meta_image_base = meta['image_base']
               if image_base is not None:
                   delta = image_base - meta_image_base
                   offset = offset + delta
                   self.lgr.debug('idaFuns add meta_image_base 0x%x from header 0x%x delta 0x%x new offset 0x%x' % (meta_image_base, image_base, delta, offset))
               else:
                   self.lgr.debug('idaFuns add sees meta_image_base 0x%x but no image base passed in' % meta_image_base)
        else:
            self.lgr.debug('idaFuns add no meta file at %s' % mpath)

        if os.path.isfile(funfile):
            with open(funfile) as fh:
                fname = os.path.basename(funfile)[:-5]
                this_file_addrs = FileAddrs(fname, word_size)
                self.have_funs_for.append(fname)
                self.lgr.debug('IDAFuns add for path %s offset 0x%x fname %s word_size %s' % (path, offset, fname, word_size))
                newfuns = json.load(fh) 
                tmp_list = list(newfuns.keys())
                for f in sorted(tmp_list):
                    fun_int = int(f)
                    fun = fun_int + offset
                    if fun in self.funs:
                        self.lgr.error('idaFuns collision on function 0x%x (%s) fun_int 0x%x offset 0x%x file: %s' % (fun, newfuns[f]['name'], fun_int, offset, funfile))
                        break
                    self.funs[fun] = {}
                    if 'ranges' in newfuns[f]:
                        self.funs[fun]['ranges'] = []
                        for frange in newfuns[f]['ranges']:
                            orig_start = frange['start']
                            frange['start'] = frange['start']+offset
                            frange['end'] = frange['end']+offset
                            self.funs[fun]['ranges'].append(frange)
                            if this_file_addrs.start is None:
                                this_file_addrs.start = frange['start']
                                self.lgr.debug('idaFuns add is ranges fname %s first fun is 0x%x orig_start 0x%x fun_int 0x%x offset 0x%x new start 0x%x' % (fname, fun, orig_start, fun_int, offset, this_file_addrs.start))
                            this_file_addrs.end = frange['end']
                        
                    else:
                        self.funs[fun]['start'] = fun
                        self.funs[fun]['end'] = newfuns[f]['end']+offset
                        if this_file_addrs.start is None:
                            this_file_addrs.start = fun
                            this_file_addrs.end = self.funs[fun]['end']
                            self.lgr.debug('idaFuns add fname %s first fun is 0x%x' % (fname, fun))
                        elif self.funs[fun]['end'] > this_file_addrs.end:
                            this_file_addrs.end = self.funs[fun]['end']
                    this_file_addrs.fun_list.append(fun)
                    fun_name = newfuns[f]['name']
                    fun_name = rmPrefix(fun_name)
                    self.funs[fun]['name'] = fun_name
                    if 'adjust_sp' in newfuns[f]:
                        self.funs[fun]['adjust_sp'] = newfuns[f]['adjust_sp']
                    #if fun_name == 'memcpy':
                    #    self.lgr.debug('idaFuns memcpy fun 0x%x fun_int 0x%x offset 0x%x' % (fun, fun_int, offset))
                    fun_name = rmPrefix(fun_name)
                    if fun_name in add_mangle:
                        #self.lgr.debug('****************** %s in add mangle as %s' % (fun_name, add_mangle[fun_name]))
                        demangled = add_mangle[fun_name]
                        fun_name = rmPrefix(demangled)
                        self.funs[fun]['name'] = fun_name
                    elif fun_name.startswith('_ZNK'):
                        self.lgr.debug('#################### %s not in mangle? ' % fun_name)
                   
                # end of for each function
                if this_file_addrs.start is not None:
                    self.fname_addrs[fname] = this_file_addrs
                    if this_file_addrs.end > self.max_group_addr:
                        self.max_group_addr = this_file_addrs.end
        else:
            self.lgr.debug('IDAFuns NOTHING at %s' % funfile)
            pass

 
    def isFun(self, fun):
        ''' The given fun is the rebased value '''
        retval = False
        if fun is not None:
            if fun in self.funs:
                retval = True
        else:
            self.lgr.debug('idaFuns isFun called with fun of None')
        return retval

    def getAddr(self, name):
        ''' return the start and end of a function (loaded) given its name '''
        for fun in self.funs:
            if self.funs[fun]['name'] == name:
                if 'ranges' in self.funs[fun]:
                    return self.funs[fun]['ranges'][0]['start'], self.funs[fun]['ranges'][0]['end']
                else:
                    return self.funs[fun]['start'], self.funs[fun]['end']
        return None, None
 
    def getName(self, fun):
        ''' Given a function address (loaded), return the name '''
        retval = None
        if fun is not None:
            if fun in self.funs:
                retval = self.funs[fun]['name']
        return retval

    def inFun(self, ip, fun):
        ''' Is the given IP within the given function? '''
        if fun is not None:
            #self.lgr.debug('is 0x%x in %x ' % (ip, fun))
            if fun in self.funs:
                #print('start 0x%x end 0x%x' % (self.funs[fun]['start'], self.funs[fun]['end']))
                if 'ranges' in self.funs[fun]:
                    for frange in self.funs[fun]['ranges']:
                        if ip >= frange['start'] and ip <= frange['end']:
                            return True
                else:
                    if ip >= self.funs[fun]['start'] and ip <= self.funs[fun]['end']:
                        return True
            else:
                self.lgr.debug('idaFuns inFun given fun 0x%x is not a function' % fun)
        return False 

    def isInFun(self, ip, fun):
        #print('ip 0x%x start 0x%x - 0x%x' % (ip, self.funs[fun]['start'], self.funs[fun]['end']))
        retval = False
        if 'ranges' in self.funs[fun]:
            for frange in self.funs[fun]['ranges']:
                if ip >= frange['start'] and ip <= frange['end']:
                    return True
        else:
            if ip >= self.funs[fun]['start'] and ip <= self.funs[fun]['end']:
                return True
        return retval

    def getFunByGroup(self, ip):
        retval = None
        group = self.getFnameAddrs(ip)
        if group is not None:
            prev = None
            for addr in group.fun_list:
                if addr > ip:
                    if prev is None:
                        self.lgr.error('idaFuns getFunByGroup prev is None, first fun 0x%x greater than ip 0x%x' % (addr, ip))
                        return None
                    else:
                        #self.lgr.debug('idaFuns getFunByGroup found group prev is 0x%x, ip 0x%x greater than fun 0x%x' % (prev, ip , addr))
                        retval = prev
                        break
                else:
                    prev = addr
        else:
            #self.lgr.debug('idaFuns getFunByGroup no group found for ip 0x%x' % ip)
            pass
        return retval

    def getFun(self, ip):
        ''' Returns the loaded function address of the fuction containing a given ip '''
        #self.lgr.debug('idaFuns getFun 0x%x' % ip)
        if self.fun_cache is not None and self.isInFun(ip, self.fun_cache):
            return self.fun_cache
        if ip is not None:
            fun = self.getFunByGroup(ip)
            if fun is None:
                #self.lgr.debug('idaFuns getFun failed to find fun for ip 0x%x, do not bother with brute force search' % ip)
                pass
                
                #for fun in self.funs:
                #    if self.isInFun(ip, fun):
                #        self.fun_cache = fun
                #        return fun
                #self.lgr.debug('idaFuns getFun failed to find fun for ip 0x%x, while using the full search' % ip)
            else:
                return fun
        else:
            self.lgr.error('idaFuns getFun called with ip of None')
        return None

    def getFunName(self, ip):
        ''' Return the function name of the function containing a given IP (loaded) '''
        retval = None
        if ip is not None:
            if ip in self.funs:
                retval = self.funs[ip]['name']
            else:
                fun = self.getFun(ip)
                if fun is not None:
                    retval = self.funs[fun]['name']
        return retval

    def showFuns(self, search=None):
        for fun in sorted(self.funs):
            fun_addr = int(fun)
            if 'ranges' in self.funs[fun]:
                if search is not None:
                    if search in self.funs[fun]['name']:
                        print('\t%20s \t0x%x\t%x' % (self.funs[fun]['name'], fun_addr))
                else:
                    print('\t%20s \t0x%x\t%x' % (self.funs[fun]['name'], fun_addr))

            else:
                if search is not None:
                    if search in self.funs[fun]['name']:
                        print('\t%20s \t0x%x\t%x' % (self.funs[fun]['name'], fun_addr, self.funs[fun]['end']))
                else:
                    print('\t%20s \t0x%x\t%x' % (self.funs[fun]['name'], fun_addr, self.funs[fun]['end']))


    def demangle(self, fun):
        ''' Return the demangled function name based on IDA analysis. '''
        retval = fun
        if fun is not None:
            if fun in self.mangle:
                retval = self.mangle[fun]
                
            elif len(fun) > 4:
                #if '_traits' in fun:
                #    ''' TBD what level of matching matters?'''
                #    fun = fun.split('_traits')[0]
                #    fun = rmPrefix(fun)
                #    #self.lgr.debug('demangle look for fun %s' % fun)
                for mf in self.mangle:
                    if mf.startswith(fun) or fun.startswith(mf):
                        retval = self.mangle[mf]
                        #self.lgr.debug('demangle got match %s' % retval)
                        break
                
        return retval

    def showMangle(self, search=None):
        with open('/tmp/mangle.txt', 'w') as fh:
            for fun in self.mangle:
                print('mangle %s to %s' % (fun, self.mangle[fun]))
                fh.write('mangle %s to %s\n' % (fun, self.mangle[fun]))

    def isUnwind(self, ip):
        retval = False
        if ip in self.funs:
            fun = ip
        else:
            fun = self.getFun(ip)
        if fun in self.unwind:
            retval = True
        return retval

    def showFunEntries(self, fun_name):
        for fun in self.funs:
            if self.funs[fun]['name'] == fun_name:
                if 'ranges' in self.funs[fun]:
                    size = self.funs[fun]['ranges'][0]['end'] - self.funs[fun]['ranges'][0]['start']
                    print('fun entry 0x%x size %d' % (fun, size))
                else:
                    size = self.funs[fun]['end'] - self.funs[fun]['start'] 
                    print('fun entry 0x%x size %d' % (fun, size))

    def getAllFunEntries(self, fun_name):
        retval = []
        for fun in self.funs:
            if self.funs[fun]['name'] == fun_name:
                retval.append(fun)
        return retval

    def getFunEntry(self, fun_name, word_size=None):
        ''' get the loaded address of the entry of a given function name, with preference to the largest function '''
        if fun_name is None:
            return None
        self.lgr.debug('idaFuns getFunEntry %s word_size %s' % (fun_name, word_size))
        big = 0
        retval = None
        got_match = False
        for fun in self.funs:
            group = None
            if word_size is not None:
                group = self.getFnameAddrs(fun)
                if group is not None:
                    if group.word_size is not None and group.word_size != word_size:
                        self.lgr.debug('idaFuns getFunEntry ignore fun 0x%x, wrong word size wanted %d has %d' % (fun, word_size, group.word_size))
                        continue
                else:
                    self.lgr.debug('idaFuns getFunEntry no group found for fun 0x%x' % fun)
            if fun_name.startswith(self.funs[fun]['name']):
                matches = fun_name == self.funs[fun]['name']
                if not matches and got_match:
                    continue
                force_match = False
                if matches and not got_match: 
                    force_match = True
                    got_match = True
                self.lgr.debug('\tgetFunEntry got startswith match %s' % self.funs[fun]['name'])
                #print('getFunEntry got match')
                if 'ranges' in self.funs[fun]:
                    size = self.funs[fun]['ranges'][0]['end'] - self.funs[fun]['ranges'][0]['start']
                    if fun_name == 'malloc':
                        self.lgr.debug('\t wtf size 0x%X start 0x%x' % (size, self.funs[fun]['ranges'][0]['start']))
                    if size > big or force_match:
                        big = size
                        retval = self.funs[fun]['ranges'][0]['start']
                        self.lgr.debug('\tgetFunEntry retval from ranges now 0x%x' % (retval))
                        if group is not None:
                            self.lgr.debug('\tgetFunEntry group was %s word_size %s' % (group.fname, group.word_size))
                else:
                    size = self.funs[fun]['end'] - self.funs[fun]['start'] 
                    if size > big or force_match:
                        big = size
                        retval = self.funs[fun]['start']
                        self.lgr.debug('\tgetFunEntry retval now 0x%x' % retval)
        return retval
 
    def getFunLoaded(self, fun_addr):
        ''' get the loaded function entry for a given analysis function address '''
        retval = None
        if fun_addr in self.funs:
            if 'ranges' in self.funs[fun_addr]:
                retval = self.funs[fun_addr]['ranges'][0]['start']
            else:
                retval = self.funs[fun_addr]['start']
        return retval

    def getFunWithin(self, fun_name, start, end):
        big = 0
        retval = None
        self.lgr.debug('idaFuns getFunWithin look for %s within start 0x%x end 0x%x' % (fun_name, start, end))
        for fun in self.funs:
            if self.funs[fun]['name'] == fun_name:
                self.lgr.debug('idaFuns getFunWithin found match for %s, fun start 0x%x  end 0x%x' % (fun_name, self.funs[fun]['start'], self.funs[fun]['end']))
                if 'ranges' in self.funs[fun]:
                    if self.funs[fun]['ranges'][0]['start'] >= start and self.funs[fun]['ranges'][0]['end'] <= end:
                        size = self.funs[fun]['ranges'][0]['end'] - self.funs[fun]['ranges'][0]['start'] 
                        self.lgr.debug('idaFuns getFunWithin %s matches, and within, size 0x%x' % (fun_name, size))
                        if size > big:
                            big = size
                            retval = self.funs[fun]['start']
                else:
                    if self.funs[fun]['start'] >= start and self.funs[fun]['end'] <= end:
                        size = self.funs[fun]['end'] - self.funs[fun]['start'] 
                        self.lgr.debug('idaFuns getFunWithin %s matches, and within, size 0x%x' % (fun_name, size))
                        if size > big:
                            big = size
                            retval = self.funs[fun]['start']
        return retval
           
    def getFuns(self):
        return self.funs 

    def stackAdjust(self, fun_name):
        retval = 0
        for fun in self.funs:
            if self.funs[fun]['name'] == fun_name:
                #self.lgr.debug('idaFuns stackAdjust fun 0x%x matched %s' % (fun, fun_name))
                if 'adjust_sp' in self.funs[fun]:
                    retval = self.funs[fun]['adjust_sp']
                    if retval > 0:
                        break
        return retval

    def haveFuns(self, fname):
        if fname in self.have_funs_for:
            return True
        else:
            return False

    def isWrapperFor(self, fun1, fun2):
        retval = False
        if fun1 in self.funs:
            if 'wrapper_for' in self.funs[fun1]:
                if self.funs[fun1]['wrapper_for'] == str(fun2):
                    retval = True
                else:
                    self.lgr.debug('idaFuns isWrapperFor fun1 has wrapper_for %s but not fun2 %s' % (self.funs[fun1]['wrapper_for'], fun2))
        else:
            self.lgr.debug('idaFuns isWrapperFor fun1 %s not in funs' % fun1)
        return retval 

    def getRecentFnameAddrs(self, addr):
        retval = None
        for faddrs in self.recent_fname_addrs:
            if addr >= faddrs.start and addr <= faddrs.end:
                retval = faddrs
                break
        return retval

    def getFnameAddrs(self, addr):
        ''' Given an address, find the group structure for lib that contains the address '''
        if addr == self.last_fail_addr:
            return None
        if self.max_group_addr is not None and addr > self.max_group_addr:
            #self.lgr.debug('idaFuns getFnameAddrs 0x%x greater than max_group 0x%x' % (addr, max_group_addr))
            return None
        retval = None
        for fname in self.fname_addrs:
            if self.fname_addrs[fname].start is None:
                self.lgr.error('idaFuns getFnameAddrs fname %s has no start' % fname)
                return None
            #self.lgr.debug('idaFuns getFnameAddrs 0x%x try fname %s with start 0x%x end 0x%x' % (addr, fname, self.fname_addrs[fname].start, self.fname_addrs[fname].end))
            if addr >= self.fname_addrs[fname].start and addr <= self.fname_addrs[fname].end:
                if fname == 'msvcrt.dll':
                    self.lgr.debug('idaFuns getFnameAddrs 0x%x got fname %s with start 0x%x end 0x%x' % (addr, fname, self.fname_addrs[fname].start, self.fname_addrs[fname].end))
                retval = self.fname_addrs[fname]
                break
        if retval is None:
            #self.lgr.debug('idaFuns getFnameAddrrs failed on 0x%x' % addr)   
            self.last_fail_addr = addr
        return retval

