"""Domain core: the vocabulary of the system.

Nothing in this package performs I/O, imports a third-party library, or knows
which speech provider, audio backend, or user interface is in use. Everything
else in the codebase may depend on it; it depends on no one.
"""
