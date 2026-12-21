from simics import *
import decode
import decodeArm
import decodePPC32
class ReverseToData():
    def __init__(self, top, cpu, mem_utils, value, lgr, kernel=True, limit=1000):
        self.value = value
        self.top = top
        self.cpu = cpu
        self.kernel = kernel
        self.mem_utils = mem_utils
        self.lgr = lgr
        self.limit = limit
        self.decode = None
        if cpu.architecture.startswith('arm'):
            self.decode = decodeArm
            self.lgr.debug('reverseToData using arm decoder')
        elif cpu.architecture == 'ppc32':
            self.decode = decodePPC32
            self.lgr.debug('reverseToData using PPC32 decoder')
        else:
            self.decode = decode

    def skipToTest(self, cycle):
        return self.top.skipToCycle(cycle, disable=True, cpu=self.cpu)

    def getAddr(self):
        retval = None
        done = False
        limit_count = 0
        while not done:
            limit_count += 1
            if limit_count > self.limit:
                self.lgr.error('reverseToData doRev over limit of %d' % limit)
                break
            prev_cycle = self.cpu.cycles - 1
            self.skipToTest(prev_cycle)
            eip = self.top.getEIP(self.cpu)
            instruct = SIM_disassemble_address(self.cpu, eip, 1, 0)
            if instruct[1].startswith('mov'):
                op1, op0 = self.decode.getOperands(instruct[1])
                if decode.isReg(op0):
                    address = self.decode.getAddressFromOperand(self.cpu, self.mem_utils, op1, self.lgr)
                    if address is not None:
                        data = None
                        reg_len = self.decode.regLen(op0)
                        if reg_len == 8:
                            data = self.mem_utils.readWord(self.cpu, address) 
                        elif reg_len == 4:
                            data = self.mem_utils.readWord32(self.cpu, address) 
                        else:
                            self.lgr.debug('revereseToData not yet handling reg len %d' % reg_len)
                        if data is not None:
                            self.lgr.debug('reverseToDdata doRev data 0x%x from eip 0x%x %s' % (data, eip, instruct[1]))
                            if data == self.value:
                                print('bingo, value was in address 0x%x' % address)
                                done = True
                                retval = address
        return retval
