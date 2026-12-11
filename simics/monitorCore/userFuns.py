import os
'''
User-defined memsomething functions from a file:
    program fun_name value_type param1 param2
Currently only supports string copy-type functions where param1 is the destination.
'''
def getKeyValue(item, lgr):
    retval = (None, None)
    if ':' in item:
        key, value = item.split(':', 1)
        if key in ['word_size', 'dest', 'src', 'count', 'range_src', 'range_count']:
            if key in ['word_size', 'range_count']:
                if value.startswith('0x'):
                    int_value = int(value, 16)
                else:
                    int_value = int(value)
                retval = (key, int_value)
            else:
                retval = (key, value)
        else:
            lgr.error('failed getting key-value from %s' % item)
            
    return retval

class FunDef():
    def __init__(self, program, fun_name, value_type, param1, param2, param_dict):
        self.program = program
        self.fun_name = fun_name
        self.value_type = value_type
        self.param1 = param1
        self.param2 = param2
        self.param_dict = param_dict

class UserFuns():
    def __init__(self, fun_file, cpu, mem_utils, lgr):
        self.lgr = lgr
        self.mem_utils = mem_utils
        self.cpu = cpu
        if not os.path.isfile(fun_file):
            self.lgr.error('userFuns no file at %s' % fun_file)
            return
        self.fun_defs = []
        with open(fun_file) as fh:
            self.lgr.debug('userFuns reading from %s' % fun_file)
            #some-authd decrypt_value string src dest
            for line in fh:
                param_dict = {}
                line = line.strip()
                if line.startswith('#'):
                    continue
                parts = line.split()
                program = parts[0]            
                fun_name = parts[1]            
                value_type = parts[2]            
                if value_type == 'rollown':
                    param1 = None
                    param2 = None
                    for item in parts[3:]:
                        key, value = getKeyValue(item, self.lgr)
                        param_dict[key] = value
                else:
                    # backward compat.  tbd update
                    param1 = parts[3]
                    param2 = parts[4]
                fun_rec = FunDef(program, fun_name, value_type, param1, param2, param_dict)
                self.fun_defs.append(fun_rec)

    def isFun(self, fun_name):
        retval = False
        for fun_rec in self.fun_defs:
            if fun_rec.fun_name == fun_name:
                 retval = True
                 break
        self.lgr.debug('userFuns isFun %s %r' % (fun_name, retval))
        return retval

    def isString(self, fun_name):
        retval = False
        for fun_rec in self.fun_defs:
            if fun_rec.fun_name == fun_name:
                if fun_rec.value_type == 'string':
                    retval = True
                    break
        return retval

    def getRange(self, mem_something):
        retval = (None, None)
        for fun_rec in self.fun_defs:
            if fun_rec.fun_name == mem_something.fun:
                if 'range_src' in fun_rec.param_dict:
                    if fun_rec.param_dict['range_src'] == 'dest':
                        range_start = mem_something.dest
                        range_count = fun_rec.param_dict['range_count']
                        retval = (range_start, range_count)
                    else:
                        self.lgr.error('userFuns getRange range_src only supports dest for now, got %s' % fun_rec.param_dict['range_src'])
                break
        return retval

    def getOneParam(self, param_name, word_size):
        if param_name.startswith('sp'):
            # assumes return address adjustment made in the userFun definition file, i.e., sp1 vs sp0
            sp = self.mem_utils.getRegValue(self.cpu, 'sp') 
            stack_offset = int(param_name[2:])
            stack_addr = sp + (word_size * stack_offset)
            value = self.mem_utils.readAppPtr(self.cpu, stack_addr, size=word_size)
        else:
            value = self.mem_utils.getRegValue(self.cpu, param_name)
        return value

    def getParams(self, param_list, fun_name, mem_something):
        ''' populate mem_something per the fun_rec for the given fun_name'''
        retval = None
        for fun_rec in self.fun_defs:
            if fun_rec.fun_name == fun_name:
                if fun_rec.value_type  == 'string':
                    if fun_rec.param2 == 'src':
                        mem_something.src = param_list[1] 
                        mem_something.length = self.mem_utils.getStrLen(self.cpu, mem_something.src)
                        if fun_rec.param1 == 'dest':
                            mem_something.dest = param_list[0] 
                            self.lgr.debug('userFuns getParams src 0x%x length 0x%x dest 0x%x' % (mem_something.src, mem_something.length, mem_something.dest))
                        else:
                            self.lgr.error('userFuns not finished, param2 not dest')
                    else:
                        self.lgr.error('userFuns not finished, param1 not src')
                if fun_rec.value_type  == 'rollown':
                    if 'word_size' not in fun_rec.param_dict:
                        self.lgr.error('userFuns rollown missing word_size')
                        return False
                    word_size = fun_rec.param_dict['word_size'] 
                    for item in fun_rec.param_dict:
                        if item == 'word_size':
                            pass
                        elif item == 'dest':
                            mem_something.dest = self.getOneParam(fun_rec.param_dict[item], word_size)
                            self.lgr.debug('userFun dest 0x%x from %s item %s' % (mem_something.dest, fun_rec.param_dict[item], item)) 
                        elif item == 'src':
                            mem_something.src = self.getOneParam(fun_rec.param_dict[item], word_size)
                            self.lgr.debug('userFun src 0x%x from %s item %s' % (mem_something.src, fun_rec.param_dict[item], item)) 
                        elif item == 'count':
                            mem_something.count = self.getOneParam(fun_rec.param_dict[item], word_size)
                        elif item in ['range_src', 'range_count']:
                            pass
                        else:
                            self.lgr.error('userFuns unknown rollown dictionary item %s' % item)
                            return False
                else:
                    self.lgr.error('userFuns can only handle value type of string for now')
                    return False
    def getMsg(self, mem_something):
        retval = ' %d bytes' % (mem_something.count)
        return retval
