"""The engine package (#584).

Code moves here one boundary at a time, one subpackage per domain named in
engine-modules.json, with the old scripts/ module left behind as a thin shim so
every caller and CLI keeps working. The package sits inside scripts/ so that
every entry point that already has scripts/ on sys.path can import it.
See docs/primitives/engine-modules.md.
"""
