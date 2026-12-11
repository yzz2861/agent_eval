``Path.iterdir`` now indexes entries incrementally, so directory objects
reflect entries appended to an open zipfile without rescanning unchanged
members.
