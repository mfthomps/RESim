class Chunker():
    def __init__(self, buf, chunk_size, lgr):
        self.buf = buf
        self.lgr = lgr
        self.buf_end = len(buf)
        self.chunk_size = chunk_size
        self.offset = 0

    def numChunks(self):
        if not self.buf:
            return 0
        return (len(self.buf) + self.chunk_size - 1) // self.chunk_size

    def nextChunk(self):
        retval = None
        if self.buf is not None:
            end = min(self.offset + self.chunk_size, self.buf_end)
            retval = self.buf[self.offset:end]
            self.offset = end
            if self.offset >= self.buf_end:
                self.buf = None
        else:
            self.lgr.debug('Chunker chunk but no buf')
        return retval

    def msg(self):
        return 'number of chunks: %d' % self.numChunks()

