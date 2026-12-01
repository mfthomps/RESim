#!/usr/bin/env python3
#
# given a an AFL session named by target, compare all of the coverage
# files and de-dupe them, creating a list of the smallest queue files
# that generate a unique a set of hits.  We consider a set of hits to
# be unique if there is not superset to it.
#
import sys
import os
import glob
import json
import argparse
import functools
from multiprocessing import Pool, Array, cpu_count
from array import array
try:
    import ConfigParser
except:
    import configparser as ConfigParser
resim_dir = os.getenv('RESIM_DIR')

sys.path.append(os.path.join(resim_dir, 'simics', 'monitorCore'))
import aflPath

# globals
flist = []
#remaining_array = Array()
hit_dict = {}

#for hit in hits1:
#    print('0x%x' % hit)

def getHeader(ini):
    config = ConfigParser.ConfigParser()
    config.read(ini)
    retval = None
    if not config.has_option('ENV', 'AFL_UDP_HEADER'):
        print('no AFL_UDP_HEADER in %s' % ini)
    else:
        retval = config.get('ENV', 'AFL_UDP_HEADER')
        print('found header: %s' % retval)
    return retval

def getPackets(f, header):
    retval = -1
    with open(f) as fh:
        data = fh.read()
        retval = data.count(header) 
    return retval  

def listMatch(l1, l2):
    if functools.reduce(lambda x, y : x and y, map(lambda p, q: p == q,l1,l2), True): 
        return True
    else: 
        return False
    
def saveUnique(hit_dict, target):
    flist = list(hit_dict.keys())
    afl_path = os.getenv('AFL_DATA')
    target_path = os.path.join(afl_path, 'output', target, target+'.unique') 
    with open(target_path, 'w') as fh:
        json.dump(flist, fh)

def getQFile(f):
        base = os.path.basename(f)
        parent = os.path.dirname(f)
        instance = os.path.dirname(parent)
        queue = os.path.join(instance, 'queue', base)
        if not os.path.isfile(queue):
            queue = os.path.join(instance, 'manual_queue', base)
            if not os.path.isfile(queue):
                realqueue = os.path.join(instance, 'queue', base)
                print('No file at %s' % queue)
                print('or at %s' % realqueue)
                queue = None
        return queue
                

def checkFileFirst(f, udp_header, args, prefix, first_dict, tossed_list):
    ''' Populate the first_dict with a json of hits for each file.  
    get its corresponding queue file. return True if we tossed any'''
    retval = False
   
    queue = getQFile(f)
    if queue is not None:
 
        queue_len = os.path.getsize(queue)
        if args.max_size is not None and queue_len > args.max_size:
            return

        # get the number of udp packets, if recorded 
        udp_count = 0
        if udp_header is not None:
            with open(queue, 'br') as fh:
                data = fh.read()
                udp_count = data.count(udp_header)
                if udp_count > 1:
                    return

        try:
            hits = json.load(open(f))
        except:
            print('Failed loading json %s' % f)
            if args.ignore_missing:
                return
            else:
                exit(1)

        # Is there already a first_dict entry having the exact same hits?
        numhits = len(hits)
        gotmatch = None
        orig_seed = ',orig:'
        if orig_seed not in f:
            for item in first_dict:
                if item == f:
                    continue
                if first_dict[item] is not None and len(first_dict[item]) == numhits: 
                    if listMatch(first_dict[item], hits):
                        #print('\thits in item %s matches f %s' % (item, f))
                        gotmatch = item
                        break

        rel_path = aflPath.getRelativePath(f, args.target)
        #print('rel_path is %s' % rel_path)
        if True:
            if (gotmatch is None or orig_seed in rel_path): 
                if f not in first_dict:
                    #print('\tnew hit list %d hits %s gotmatch %s' % (numhits, rel_path, gotmatch))
                    #hit_dict[rel_path] = hits
                    first_dict[f] = hits
            else:
                #print('\t%s %d hits already in gotmatch %s' % (rel_path, numhits, gotmatch))
                full = os.path.join(prefix, rel_path)
                this_count = 0
                if udp_header is not None:
                    with open(full, 'br') as fh:
                        data = fh.read()
                        this_count = data.count(udp_header)
                if udp_count < this_count and orig_seed not in gotmatch:
                    #print('\t\tbut this one has fewer UDP headers so replace it path %s' % rel_path)
                    first_dict[gotmatch] = None
                    #print('\t\tremoved first_dict[%s] udp' % gotmatch)
                    #hit_dict[rel_path] = hits
                    first_dict[f] = hits
                    tossed_list.append(gotmatch) 
                    retval = True
                elif queue_len < os.path.getsize(full) and orig_seed not in gotmatch:
                    #print('\t\tbut this one is smaller, so replace it path %s' % rel_path)
                    first_dict[gotmatch] = None
                    #print('\t\tremoved first_dict[%s] queue len' % gotmatch)
                    #hit_dict[rel_path] = hits
                    first_dict[f] = hits
                    tossed_list.append(gotmatch)
                    retval = True
                elif f in first_dict and first_dict[f] is not None:
                    #print('\t\tXXXXXduplicate size and hits removed %s from first_dict' % f)
                    first_dict[f] = None
                    tossed_list.append(f)
                    retval = True
                else:
                    #print('\t\t-----duplicate size and hits %s already removed from first_dict' % f)
                    pass
      
    return retval

def checkMulti(flist, all_hits, udp_header, hit_dict): 
    ''' find multi-udp sessions that led to new hits '''
    print('checkMulti')
    multi_hits = {}
    for f in flist:
        json_hits = json.load(open(f))
        for hit in json_hits:
            if hit not in all_hits:
                if f not in multi_hits:
                    multi_hits[f] = []
                #print('new hit %s in %s' % (hit, f)) 
                multi_hits[f].append(hit)

    ''' remove subsets '''
    rm_list = []
    for f in multi_hits:
        for this_f in multi_hits:
            if f == this_f:
                continue
            got_one = False
            for hit in multi_hits[this_f]:
                if hit not in multi_hits[f]:
                    got_one = True
                    break
            if not got_one:
                ''' all hits in this_f already in f, remove one of them '''    
                if len(multi_hits[f]) == len(multi_hits[this_f]):
                    #print('same number of hits')
                    ''' same hits.  consider packet numbers '''
                    json_hits = json.load(open(f))
                    this_json_hits = json.load(open(this_f))
                    pcount = 0
                    pcount_this = 0
                    for hit in multi_hits[f]:
                        #print('len of this_json_hits: %d' % len(json_hits))
                        #print(f)
                        #print('is is %s' % str(json_hits[hit]))
                        pcount = pcount + int(json_hits[hit]['packet_num'])
                        #print('len of this_json_hits: %d' % len(this_json_hits))
                        pcount_this = pcount_this + int(this_json_hits[hit]['packet_num'])
                    #if pcount != pcount_this:
                    #    print('pcount %d  pcount_this %d' % (pcount, pcount_this))
                    if pcount < pcount_this:
                        ''' this_f hit with higher packet numbers '''
                        if this_f not in rm_list:
                            rm_list.append(this_f)
                    else:
                        if f not in rm_list:
                            rm_list.append(f)
                else:  
                    if this_f not in rm_list:
                        rm_list.append(this_f)


    for f in rm_list:
        del multi_hits[f]

    for f in multi_hits:
        q = getQFile(f)
        if udp_header is not None:
            with open(q, 'br') as fh:
                data = fh.read()
                this_count = data.count(udp_header)
        hit_dict[f] = multi_hits[f] 
        print('%d new hits and %d headers in %s' % (len(multi_hits[f]), this_count, f))
    return hit_dict
    
def rmSubsets(f):
    global flist, remaining_array, hit_dict
    #print('remove subsets for %s' % f)
    all_hits = []
    did_orig_basenames = []
    index = flist.index(f)
    f_hits = list(hit_dict[f])
    f_size = len(f_hits)
    #print('index %d, remaining_index[%d] is %d' % (index, index, remaining_array[index]))
    if remaining_array[index] != 0 and ',orig:' not in f:
        for this_f in flist:
            if this_f == f:
                continue
            this_f_index = flist.index(this_f)
            if remaining_array[this_f_index] == 0:
                continue
            if ',orig:' in this_f:
                basename = os.path.basename(this_f)
                if basename in did_orig_basenames:
                    #print('removing orig %s' % this_f)
                    remaining_array[this_f_index] = 0
                else:
                    #print('allowing orig %s' % this_f)
                    did_orig_basenames.append(basename)
                continue
            got_dif = False
            ''' if all the hits in f are found in this_f, then remove f '''
            first_match = None 
            hit_dict_list = []
            for hit in f_hits:
                if hit not in all_hits:
                    all_hits.append(hit)
                if hit not in hit_dict[this_f]:
                    got_dif = True
                    break
                elif first_match is None:
                    hit_dict_list = list(hit_dict[this_f].keys())
                    first_match = hit_dict_list.index(hit)
                    #print('\t first_match %d len of hit_dict_list %d' % (first_match, len(hit_dict_list)))
            if not got_dif and len(f_hits) < len(hit_dict_list):
                # already accounted for matched sizes in checkFileFirst
                end = first_match + len(f_hits)
                therange = hit_dict_list[first_match:end]
                if not listMatch(f_hits, therange):
                    got_dif = True
                    #print('was a subset, but order differed between f %s (len %d) and this_f %s (len %d) first_match %d end %d' % (f, len(f_hits), this_f, len(hit_dict_list), first_match, end))
            if not got_dif:
                ''' no hits in f that are not in this_f, remove f'''
                #this_f_size = len(hit_dict[this_f])
                #delta = f_size - this_f_size
                #if delta > this_f_size:
                #    print('no hits in %s (this_f) that are not in %s (f), however size diff %d is greater than size of this_f %d' % (this_f, f, delta, this_f_size))
                #    pass
                #else:
                if len(hit_dict[this_f]) > len(f_hits):
                    #print('no hits in %s (f) that are not in %s (this_f), remove f' % (f, this_f))
                    remaining_array[index] = 0
                    break
                else:
                    #did_match = listMatch(f_hits, hit_dict[this_f])
                    #print('no hits in %s (f) that are not in %s (this_f) but sizes %d %d match: %r' % (f, this_f, len(f_hits), len(hit_dict[this_f]), did_match))
                    pass

    #if remaining_array[index] != 0:
    #    print('done with %s  IS GOOD index %d' % (f, index))
    #else:
    #    print('done with %s  WAS REMOVED index %d' % (f, index))
    return all_hits

def main():
    global flist, remaining_array, hit_dict
    parser = argparse.ArgumentParser(prog='dedupCoverage', description='Create a deduped file of all unique coverage files.')
    parser.add_argument('ini', action='store', help='The name of the ini file.')
    parser.add_argument('target', action='store', help='The AFL target, generally the name of the workspace.')
    parser.add_argument('-s', '--max_size', action='store', type=int, help='Eleminate queue files larger than this value.')
    parser.add_argument('-i', '--ignore_missing', action='store_true', help='Ignore missing coverage files.')
    args = parser.parse_args()
    if args.target.endswith('/'):
        args.target = args.target[:-1]

    udp_header = getHeader(args.ini)
    if udp_header is not None:
        udp_header = udp_header.encode()

    flist = aflPath.getAFLCoverageList(args.target, get_all=True)

    prefix = aflPath.getTargetPath(args.target)
    print('prefix is %s' % prefix)

    ''' populate the hit_dict for each coverage file '''
    print('%d files in coverage list' % len(flist))
    done = False
    loop = 0
    first_dict = {}
    tossed_list = []
    while not done:
        loop += 1
        any_remove = False
        for f in flist:
            if f in tossed_list:
                continue
            #print('loop %d call checkFile for %s' % (loop, f))
            did_remove = checkFileFirst(f, udp_header, args, prefix, first_dict, tossed_list)
            any_remove = any_remove | did_remove
        if not any_remove:
            print('Out of loop after %d iterations' % loop)
            done = True
        if loop > 100:
           print('too many checkFileFirst loops, bail')
           break

    for item in first_dict:
        if first_dict[item] is not None:
            hit_dict[item] = first_dict[item]
    print('after first pass %d paths' % len(hit_dict))
    #exit(0) 
    ''' remove subsets '''
    remove_set = []
    all_hits = []
    # hack to avoid duplicates of seeds
    flist = list(hit_dict.keys())
    remaining_array = Array("i", len(flist))
    for i in range(len(flist)):
        remaining_array[i] = 1
    num_cpus = cpu_count()
    print('at start, remaining_array[0] is %d' % remaining_array[0])
    print('num_cpus is %d' % num_cpus)
    with Pool(num_cpus) as p:
        results = p.map(rmSubsets, flist)

    for hit_list in results:
        for hit in hit_list:
            if hit not in all_hits:
                all_hits.append(hit)

    index = 0

    for index in range(len(remaining_array)):
        if remaining_array[index] == 0:
            del hit_dict[flist[index]]
    print('after subset pass %d paths and %d hits' % (len(hit_dict), len(all_hits)))
  
    if udp_header is not None: 
        hit_dict = checkMulti(flist, all_hits, udp_header, hit_dict) 

    ''' report results '''
    for f in hit_dict:
        full = os.path.join(prefix, f)
        full_queue = full.replace('coverage', 'queue')
        if not os.path.isfile(full_queue):
            full_queue = full.replace('coverage', 'manual')
            if not os.path.isfile(full_queue):
                print('Error, could not find queue file for %s' % full)
                continue
            
        count_str = ''
        if udp_header is not None:
            with open(full_queue, 'br') as fh:
                data = fh.read()
                this_count = data.count(udp_header)
                count_str = 'udp count: %d' % this_count
        print('hits: %d fsize: %d %s %s' % (len(hit_dict[f]), os.path.getsize(full_queue), count_str, full_queue))
    print('got %d unique hit lists' % len(hit_dict))
    saveUnique(hit_dict, args.target)

if __name__ == '__main__':
    sys.exit(main())
