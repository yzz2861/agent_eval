import os
import mmap
import struct
import shutil
import logging

from .version import VERSION
from .pickle import to_bytes, loads, dumps

logger = logging.getLogger(__name__)

TAIL_BOUNDARY_VERIFY_LIMIT = 4096
LENGTH_FIELD_SIZE = 4
RECORD_FRAME_OVERHEAD = 8


class Journal(object):

    def add(self, command, idx, term):
        raise NotImplementedError

    def clear(self):
        raise NotImplementedError

    def deleteEntriesFrom(self, entryFrom):
        raise NotImplementedError

    def deleteEntriesTo(self, entryTo):
        raise NotImplementedError

    def __getitem__(self, item):
        raise NotImplementedError

    def __len__(self):
        raise NotImplementedError

    def _destroy(self):
        raise NotImplementedError

    def setRaftCommitIndex(self, raftCommitIndex):
        raise NotImplementedError

    def getRaftCommitIndex(self):
        raise NotImplementedError

    def setCurrentTerm(self, term, votedForNodeId):
        raise NotImplementedError

    def getCurrentTerm(self):
        raise NotImplementedError

    def getVotedForNodeId(self):
        raise NotImplementedError

    def onOneSecondTimer(self):
        pass


class JournalCorruptionError(Exception):

    def __init__(self, message, offset=None, record_index=None,
                 expected_length=None, actual_length=None):
        super(JournalCorruptionError, self).__init__(message)
        self.offset = offset
        self.record_index = record_index
        self.expected_length = expected_length
        self.actual_length = actual_length


class MemoryJournal(Journal):

    def __init__(self):
        self.__journal = []
        self.__bytesSize = 0
        self.__lastCommitIndex = 0
        self.__currentTerm = 0
        self.__votedForNodeId = None

    def add(self, command, idx, term):
        self.__journal.append((command, idx, term))

    def clear(self):
        self.__journal = []

    def deleteEntriesFrom(self, entryFrom):
        del self.__journal[entryFrom:]

    def deleteEntriesTo(self, entryTo):
        self.__journal = self.__journal[entryTo:]

    def __getitem__(self, item):
        return self.__journal[item]

    def __len__(self):
        return len(self.__journal)

    def _destroy(self):
        pass

    def setRaftCommitIndex(self, raftCommitIndex):
        pass

    def getRaftCommitIndex(self):
        return 1

    def setCurrentTerm(self, term, votedForNodeId):
        self.__currentTerm = term
        self.__votedForNodeId = votedForNodeId

    def getCurrentTerm(self):
        return self.__currentTerm

    def getVotedForNodeId(self):
        return self.__votedForNodeId



class ResizableFile(object):

    def __init__(self, fileName, initialSize = 1024, resizeFactor = 2.0, defaultContent = None):
        self.__fileName = fileName
        self.__resizeFactor = resizeFactor
        if not os.path.exists(fileName):
            with open(fileName, 'wb') as f:
                if defaultContent is not None:
                    f.write(defaultContent)
        self.__f = open(fileName, 'r+b')
        self.__mm = mmap.mmap(self.__f.fileno(), 0)
        currSize = self.__mm.size()
        if currSize < initialSize:
            try:
                self.__mm.resize(initialSize)
            except (SystemError, OSError):
                self.__extand(initialSize - currSize)

    def write(self, offset, values):
        size = len(values)
        while offset + size > self.__mm.size():
            currSize = self.__mm.size()
            newSize = max(int(currSize * self.__resizeFactor), offset + size)
            try:
                self.__mm.resize(newSize)
            except (SystemError, OSError):
                self.__extand(newSize - currSize)
        self.__mm[offset:offset + size] = values

    def read(self, offset, size):
        return self.__mm[offset:offset + size]

    def size(self):
        return self.__mm.size()

    def __extand(self, bytesToAdd):
        self.__mm.close()
        self.__f.close()
        with open(self.__fileName, 'ab') as f:
            f.write(b'\0' * bytesToAdd)
        self.__f = open(self.__fileName, 'r+b')
        self.__mm = mmap.mmap(self.__f.fileno(), 0)

    def _destroy(self):
        self.__mm.flush()
        self.__mm.close()
        self.__f.close()

    def flush(self):
        self.__mm.flush()


class MetaStorer(object):
    def __init__(self, path):
        self.__path = path

    def getMeta(self):
        meta = {}
        try:
            meta = loads(open(self.__path, 'rb').read())
        except:
            pass
        return meta

    def storeMeta(self, meta):
        with open(self.__path + '.tmp', 'wb') as f:
            f.write(dumps(meta))
            f.flush()
        shutil.move(self.__path + '.tmp', self.__path)

    def getPath(self):
        return self.__path


JOURNAL_FORMAT_VERSION = 1
APP_NAME = b'PYSYNCOBJ'
APP_VERSION = str.encode(VERSION)

NAME_SIZE = 24
VERSION_SIZE = 8
assert len(APP_NAME) < NAME_SIZE
assert len(APP_VERSION) < VERSION_SIZE
FIRST_RECORD_OFFSET = NAME_SIZE + VERSION_SIZE + 4 + 4
LAST_RECORD_OFFSET_OFFSET = NAME_SIZE + VERSION_SIZE + 4

#
#  APP_NAME (24b) + APP_VERSION (8b) + FORMAT_VERSION (4b) + LAST_RECORD_OFFSET (4b) +
#      record1size + record1 + record1size   +  record2size + record2 + record2size   +  ...
#                (record1)                   |               (record2)                |  ...
#

class FileJournal(Journal):

    def __init__(self, journalFile):
        self.__journalFile = ResizableFile(journalFile, defaultContent=self.__getDefaultHeader())
        self.__journal = []
        self.__recordStarts = []
        self.__recordPayloadSizes = []
        self.__recordEnds = [FIRST_RECORD_OFFSET]
        self.__integrityIssues = []
        self.__lastTailIssues = []
        self.__metaStorer = MetaStorer(journalFile + '.meta')
        self.__meta = self.__metaStorer.getMeta()
        self.__metaSaved = True
        currentOffset = FIRST_RECORD_OFFSET
        lastRecordOffset = self.__getLastRecordOffset()
        fileSize = self.__journalFile.size()
        if lastRecordOffset < FIRST_RECORD_OFFSET or lastRecordOffset > fileSize:
            raise JournalCorruptionError(
                'Invalid journal last-record offset %d' % lastRecordOffset,
                offset=LAST_RECORD_OFFSET_OFFSET,
                expected_length=FIRST_RECORD_OFFSET,
                actual_length=lastRecordOffset)
        while currentOffset < lastRecordOffset:
            recordStart = currentOffset
            nextRecordSize = self.__readUInt32(recordStart)
            recordEnd = recordStart + RECORD_FRAME_OVERHEAD + nextRecordSize
            trailingOffset = recordStart + LENGTH_FIELD_SIZE + nextRecordSize
            if nextRecordSize < 16 or recordEnd > lastRecordOffset or recordEnd > fileSize:
                raise JournalCorruptionError(
                    'Journal record at offset %d is outside the confirmed boundary' % recordStart,
                    offset=recordStart,
                    record_index=len(self.__journal),
                    expected_length=lastRecordOffset,
                    actual_length=recordEnd)
            nextRecordData = self.__journalFile.read(recordStart + LENGTH_FIELD_SIZE, nextRecordSize)
            if len(nextRecordData) != nextRecordSize:
                raise JournalCorruptionError(
                    'Journal record payload at offset %d is truncated' % (recordStart + 4),
                    offset=recordStart + 4,
                    record_index=len(self.__journal),
                    expected_length=nextRecordSize,
                    actual_length=len(nextRecordData))
            command = nextRecordData[16:]
            idx, term = struct.unpack('<QQ', nextRecordData[:16])
            self.__journal.append((command, idx, term))
            trailingSize = self.__readUInt32(trailingOffset)
            if trailingSize != nextRecordSize:
                issue = JournalCorruptionError(
                    'Inconsistent duplicate record length at offset %d' % trailingOffset,
                    offset=trailingOffset,
                    record_index=len(self.__journal) - 1,
                    expected_length=nextRecordSize,
                    actual_length=trailingSize)
                self.__integrityIssues.append(issue)
                logger.error(str(issue))
            self.__recordStarts.append(recordStart)
            self.__recordPayloadSizes.append(nextRecordSize)
            self.__recordEnds.append(recordEnd)
            currentOffset = recordEnd
        if currentOffset != lastRecordOffset:
            raise JournalCorruptionError(
                'Journal parse ended at %d instead of confirmed offset %d' %
                (currentOffset, lastRecordOffset),
                offset=lastRecordOffset,
                expected_length=lastRecordOffset,
                actual_length=currentOffset)
        self.__currentOffset = currentOffset

    def __getDefaultHeader(self):
        appName = APP_NAME + b'\0' * (NAME_SIZE - len(APP_NAME))
        appVersion = APP_VERSION + b'\0' * (VERSION_SIZE - len(APP_VERSION))
        header = appName + appVersion + struct.pack('<II', JOURNAL_FORMAT_VERSION, FIRST_RECORD_OFFSET)
        return header

    def __getLastRecordOffset(self):
        return struct.unpack('<I', self.__journalFile.read(LAST_RECORD_OFFSET_OFFSET, 4))[0]

    def __setLastRecordOffset(self, offset):
        self.__journalFile.write(LAST_RECORD_OFFSET_OFFSET, struct.pack('<I', offset))

    def __readUInt32(self, offset):
        return struct.unpack('<I', self.__journalFile.read(offset, LENGTH_FIELD_SIZE))[0]

    def getIntegrityIssues(self):
        return list(self.__integrityIssues)

    def getLastTailIssues(self):
        return list(self.__lastTailIssues)

    def verifyIntegrity(self):
        if self.__integrityIssues:
            raise self.__integrityIssues[0]

    def add(self, command, idx, term):
        self.__journal.append((command, idx, term))
        cmdData = struct.pack('<QQ', idx, term) + to_bytes(command)
        payloadSize = len(cmdData)
        cmdLenData = struct.pack('<I', len(cmdData))
        cmdData = cmdLenData + cmdData + cmdLenData
        recordStart = self.__currentOffset
        self.__journalFile.write(recordStart, cmdData)
        self.__currentOffset += len(cmdData)
        self.__recordStarts.append(recordStart)
        self.__recordPayloadSizes.append(payloadSize)
        self.__recordEnds.append(self.__currentOffset)
        self.__setLastRecordOffset(self.__currentOffset)

    def clear(self):
        self.__journal = []
        self.__recordStarts = []
        self.__recordPayloadSizes = []
        self.__recordEnds = [FIRST_RECORD_OFFSET]
        self.__integrityIssues = []
        self.__lastTailIssues = []
        self.__setLastRecordOffset(FIRST_RECORD_OFFSET)
        self.__currentOffset = FIRST_RECORD_OFFSET

    def __getitem__(self, idx):
        return self.__journal[idx]

    def __len__(self):
        return len(self.__journal)

    def deleteEntriesFrom(self, entryFrom):
        journalSize = len(self.__journal)
        if isinstance(entryFrom, bool) or not isinstance(entryFrom, int) or \
                entryFrom < 0 or entryFrom > journalSize:
            raise IndexError('Journal entry index out of range: %r' % (entryFrom,))
        boundaryOffset = self.__recordEnds[entryFrom]
        self.__verifyConfirmedBoundary(entryFrom, boundaryOffset)
        self.__lastTailIssues = self.__inspectRemovedTailBoundary(entryFrom, boundaryOffset)
        del self.__journal[entryFrom:]
        del self.__recordStarts[entryFrom:]
        del self.__recordPayloadSizes[entryFrom:]
        del self.__recordEnds[entryFrom + 1:]
        self.__currentOffset = boundaryOffset
        self.__setLastRecordOffset(boundaryOffset)
        self.__journalFile.flush()
        self.__integrityIssues = [
            issue for issue in self.__integrityIssues
            if issue.record_index is None or issue.record_index < entryFrom]

    def __verifyConfirmedBoundary(self, entryFrom, boundaryOffset):
        if entryFrom == 0:
            if boundaryOffset != FIRST_RECORD_OFFSET:
                raise JournalCorruptionError(
                    'Journal start boundary is invalid',
                    offset=boundaryOffset,
                    expected_length=FIRST_RECORD_OFFSET,
                    actual_length=boundaryOffset)
            return
        lastRetainedIndex = entryFrom - 1
        recordStart = self.__recordStarts[lastRetainedIndex]
        expectedLength = self.__recordPayloadSizes[lastRetainedIndex]
        leadingLength = self.__readUInt32(recordStart)
        trailingOffset = boundaryOffset - LENGTH_FIELD_SIZE
        trailingLength = self.__readUInt32(trailingOffset)
        if leadingLength != expectedLength or trailingLength != expectedLength:
            raise JournalCorruptionError(
                'Refusing to publish unverified journal truncation boundary',
                offset=trailingOffset,
                record_index=lastRetainedIndex,
                expected_length=expectedLength,
                actual_length=trailingLength)

    def __inspectRemovedTailBoundary(self, entryFrom, boundaryOffset):
        issues = []
        if entryFrom >= len(self.__journal):
            return issues
        recordIndex = entryFrom
        expectedLength = self.__recordPayloadSizes[recordIndex]
        leadingLength = self.__readUInt32(boundaryOffset)
        trailingOffset = boundaryOffset + LENGTH_FIELD_SIZE + expectedLength
        trailingLength = self.__readUInt32(trailingOffset)
        if leadingLength != expectedLength or trailingLength != expectedLength:
            if trailingLength != expectedLength:
                offset = trailingOffset
                actualLength = trailingLength
            else:
                offset = boundaryOffset
                actualLength = leadingLength
            issue = JournalCorruptionError(
                'Inconsistent duplicate length in removed journal tail record',
                offset=offset,
                record_index=recordIndex,
                expected_length=expectedLength,
                actual_length=actualLength)
            issues.append(issue)
            logger.error(str(issue))
        return issues

    def deleteEntriesTo(self, entryTo):
        journal = self.__journal[entryTo:]
        self.clear()
        for entry in journal:
            self.add(*entry)

    def _destroy(self):
        self.__journalFile._destroy()

    def flush(self):
        self.__journalFile.flush()

    def setRaftCommitIndex(self, raftCommitIndex):
        self.__meta['raftCommitIndex'] = raftCommitIndex
        self.__metaSaved = False

    def getRaftCommitIndex(self):
        return self.__meta.get('raftCommitIndex', 1)

    def setCurrentTerm(self, term, votedForNodeId):
        self.__meta['currentTerm'] = term
        self.__meta['votedForNodeId'] = votedForNodeId
        # Raft requires currentTerm and votedFor to be durable before any message
        # reflecting them (vote request/grant) is sent, so store synchronously.
        self.__metaStorer.storeMeta(self.__meta)
        self.__metaSaved = True

    def getCurrentTerm(self):
        return self.__meta.get('currentTerm', 0)

    def getVotedForNodeId(self):
        return self.__meta.get('votedForNodeId', None)

    def onOneSecondTimer(self):
        if not self.__metaSaved:
            self.__metaStorer.storeMeta(self.__meta)
            self.__metaSaved = True


def createJournal(journalFile = None):
    if journalFile is None:
        return MemoryJournal()
    return FileJournal(journalFile)
