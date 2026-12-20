class OpenedFile:
    '''Helper class to store information about a single opened file'''
    def __init__(self, cwd, flags, original_path, resolved_path, fd, timestamp):
        self._cwd = cwd
        self._flags = flags
        self._original_path = original_path
        self._resolved_path = resolved_path
        self._fd = fd
        self._timestamp = timestamp

        # store the paths that were used to create this file.
        # This isn't relevant for files that are only read.
        self._inputs = []

    @property
    def cwd(self):
        '''Return the current working directory'''
        return self._cwd

    @property
    def fd(self):
        '''Return the file descriptor of the opened file'''
        return self._fd

    @fd.setter
    def fd(self, fd):
        '''Set the file descriptor of the opened file'''
        self._fd = fd

    @property
    def flags(self):
        '''Return the flags used for open() or openat()'''
        return self._flags

    @property
    def original_path(self):
        '''Return the original path as used in open() or openat()'''
        return self._original_path

    @property
    def resolved_path(self):
        '''Return the resolved, cleaned up, path used in open() or openat()'''
        return self._resolved_path

    @property
    def timestamp(self):
        '''Return the timestamp of the open() or openat() call'''
        return self._timestamp

    @property
    def is_directory(self):
        '''Return if the path is opened as a directory'''
        return 'O_DIRECTORY' in self.flags

    @property
    def is_created(self):
        '''Return if the path is created (opened with O_CREAT)'''
        return 'O_CREAT' in self.flags

    @property
    def is_read(self):
        '''Return if the path is read (opened with read flags)'''
        is_read = False
        if 'O_RDONLY' in self.flags or 'O_RDWR' in self.flags:
            is_read = True
        return is_read

    @property
    def is_read_only(self):
        '''Return if the path is opened as read only'''
        return 'O_RDONLY' in self.flags

    @property
    def is_truncated(self):
        '''Return if the file is truncated (in combination with writing)'''
        return 'O_TRUNC' in self.flags

    @property
    def is_written(self):
        '''Return if the path is written to (opened with write flags)'''
        is_write = False
        if 'O_WRONLY' in self.flags or 'O_RDWR' in self.flags:
            is_write = True
        return is_write


class RenamedFile:
    def __init__(self, timestamp, original_name, original_cwd, renamed_name, renamed_cwd):
        self._timestamp = timestamp
        self._original_name = original_name
        self._original_cwd = original_cwd
        self._renamed_name = renamed_name
        self._renamed_cwd = renamed_cwd

    @property
    def timestamp(self):
        '''Return the timestamp of the rename() or renameat2() call'''
        return self._timestamp

    @property
    def original_name(self):
        '''Return the original name of the file'''
        return self._original_name

    @property
    def original_cwd(self):
        '''Return the original current working directory of the file'''
        return self._original_cwd

    @property
    def renamed_name(self):
        '''Return the renamed name of the file'''
        return self._renamed_name

    @property
    def renamed_cwd(self):
        '''Return the renamed current working directory of the file'''
        return self._renamed_cwd


class StatFile:
    '''Helper class to store information about a file queried by stat.'''
    def __init__(self, cwd, original_path, fd, timestamp):
        self._cwd = cwd
        self._original_path = original_path
        self._fd = fd
        self._timestamp = timestamp

    @property
    def cwd(self):
        '''Return the current working directory'''
        return self._cwd

    @property
    def fd(self):
        '''Return the file descriptor of the opened file'''
        return self._fd

    @fd.setter
    def fd(self, fd):
        '''Set the file descriptor of the opened file'''
        self._fd = fd

    @property
    def original_path(self):
        '''Return the original path as used in stat() or newfstatat()'''
        return self._original_path

    @property
    def timestamp(self):
        '''Return the timestamp of the stat() or newfstatat() call'''
        return self._timestamp


class TraceProcess:
    '''Helper class to store information about and state of a single
       process.

       At the end of the process' liftime this object should contain
       the entire state of the process.

       Typically the data structures in this object are set once, or
       updated with new data, but data is not deleted from fields,
       except for the 'stateful' fields (which are indicated).'''
    def __init__(self, pid, parent_pid):
        '''Initialization method for the class, sets several
           variables to default values.'''
        # The original parent PID
        self._parent_pid = parent_pid

        # The original PID
        self._pid = pid

        # child PIDs of all child processes created and launched
        self._children = []

        # current working directory
        self._cwd = None

        # Files that were opened by this process (entire lifetime)
        # These are OpenedFile objects.
        self._opened_files = []

        # Files that were closed by this process (entire lifetime)
        self._closed_files = []

        # Files that were renamed by this process (entire lifetime)
        self._renamed_files = []

        # Files that were statted by this process (entire lifetime)
        self._statted_files = []

        # Files that were read by this process (entire lifetime)
        self._read_files = []

        # Files that were written by this process (entire lifetime)
        self._written_files = []

        # The shell command associated with the process
        self._command = None

        # 'stateful' fields:
        # * fds_to_pipe
        # * pipe_to_fds
        # * open_fds

        # Mapping of file descriptors to pipes
        self._fds_to_pipe = {}

        # Mapping of pipes to file descriptors (read/write)
        self._pipe_to_fds = {}

        self._open_fds = {}

    @property
    def parent_pid(self):
        '''Return the process id of the parent process'''
        return self._parent_pid

    @parent_pid.setter
    def parent_pid(self, parent_pid):
        '''Set the process id of the parent process'''
        self._parent_pid = parent_pid

    @property
    def pid(self):
        '''Return the process id of this process'''
        return self._pid

    @property
    def children(self):
        return self._children

    @children.setter
    def children(self, children):
        self._children = children

    def add_child(self, child_pid):
        self._children.append(child_pid)

    @property
    def command(self):
        return self._command

    @command.setter
    def command(self, command):
        self._command = command

    @property
    def cwd(self):
        return self._cwd

    @cwd.setter
    def cwd(self, cwd):
        self._cwd = cwd

    @property
    def closed_files(self):
        return self._closed_files

    @closed_files.setter
    def closed_files(self, closed_files):
        self._closed_files = closed_files

    def add_closed_file(self, closed_file):
        self._closed_files.append(closed_file)

    @property
    def opened_files(self):
        return self._opened_files

    @opened_files.setter
    def opened_files(self, opened_files):
        self._opened_files = opened_files

    def add_opened_file(self, opened_file):
        self._opened_files.append(opened_file)

    @property
    def read_files(self):
        return self._read_files

    @read_files.setter
    def read_files(self, read_files):
        self._read_files = read_files

    @property
    def renamed_files(self):
        return self._renamed_files

    @renamed_files.setter
    def renamed_files(self, renamed_files):
        self._renamed_files = renamed_files

    def add_renamed_file(self, renamed_file):
        self._renamed_files.append(renamed_file)
        self._renamed_files = list(set(self._renamed_files))

    @property
    def statted_files(self):
        return self._statted_files

    @statted_files.setter
    def statted_files(self, statted_files):
        self._statted_files = statted_files

    def add_statted_file(self, statted_file):
        self._statted_files.append(statted_file)
        self._statted_files = list(set(self._statted_files))

    @property
    def written_files(self):
        return self._written_files

    @written_files.setter
    def written_files(self, written_files):
        self._written_files = written_files

    def add_written_file(self, written_file):
        self._written_files.append(written_file)
        self._written_files = list(set(self._written_files))

    @property
    def fds_to_pipe(self):
        return self._fds_to_pipe

    @fds_to_pipe.setter
    def fds_to_pipe(self, fds_to_pipe):
        self._fds_to_pipe = fds_to_pipe

    @property
    def pipe_to_fds(self):
        return self._pipe_to_fds

    @pipe_to_fds.setter
    def pipe_to_fds(self, pipe_to_fds):
        self._pipe_to_fds = pipe_to_fds

    @property
    def open_fds(self):
        return self._open_fds

    @open_fds.setter
    def open_fds(self, open_fds):
        self._open_fds = open_fds

    def add_open_fd(self, fd, opened_file):
        self._open_fds[fd] = opened_file

    def remove_fd(self, fd):
        try:
            del self._open_fds[fd]
        except:
            pass

    def is_opened(self, pathname):
        '''Check if a file has already been opened'''
        names = set(map(lambda x: x.original_path, self._opened_files)) | set(map(lambda x: x.resolved_path, self._opened_files))
        return pathname in names
