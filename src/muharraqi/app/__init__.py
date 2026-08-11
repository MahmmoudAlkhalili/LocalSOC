"""Composition root.

The only layer permitted to import from both the kernel and the adapters. Every
constructor call that wires the two halves together happens here, so the
dependency direction stays enforceable everywhere else.
"""
