Added ``zipp.MergedView``, an explicit directory view that merges
members whose names differ only in path separator spelling (forward
slash, backslash, or dot segments). Merged items retain every original
spelling and value, and listing, globbing, and opening all resolve
through one identity index that is built once per view.
