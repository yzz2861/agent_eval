=====
Usage
=====

To use soonerdb in a project::

    import soonerdb

Segment index recovery
----------------------

If a segment's derived index is missing while its data file is intact,
opening the segment rebuilds the index from one sequential pass over the
data.  The data file itself is never modified.  Recovery writes the new
index through a temporary file, so an interrupted rebuild can be retried on
the next open::

    from soonerdb import SoonerDB, IndexNotReady

    db = SoonerDB('./tmp')
    if not db.is_healthy():
        # One or more segments are still pending recovery.
        print(db.pending_segment_paths)

    db.get('a key')  # IndexNotReady if the matching segment is pending

Individual segments expose the same distinction::

    table.is_readable()   # the data records can be read end-to-end
    table.is_healthy()    # data and derived index are both usable
    table.recover()       # retry the index rebuild in place
