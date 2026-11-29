# usage: run from the root of a copy of the forge repository, as run.sh's cmd or under control.sh.
# The project's own Python test command (its Justfile, recipe docs-check), preceded by a line
# that says which interpreter mise hands it. That line is the point: with the toolchain
# directory bound at another path the tests still passed, under the system interpreter.
# Throwaway spike code.
#   M=$HOME/.local/share/mise; P=<this directory's parent>
#   control:        sh $P/control.sh <forge> <out> sh $P/second-ecosystem/forge-tests.sh
#   at host path:   SPIKE_FILES=$P/second-ecosystem/forge-tests.sh EXTRA_RO=$M:$M sh $P/run.sh <forge> <out> \
#                       net,landlock,seccomp,cgroup cmd env MISE_DATA_DIR=$M sh /opt/spike/forge-tests.sh
#   at another one: the same with EXTRA_RO=$M:/home/w/.local/share/mise and without MISE_DATA_DIR
# venv-check.sh runs the same three ways. The bun suite: cmd env PATH=$M/installs/bun/<version>/bin:/usr/bin bun test
mise exec -- python -c 'import sys; print("interpreter:", sys.executable, sys.version.split()[0])'
PYTHONDONTWRITEBYTECODE=1 mise exec -- python -m unittest discover -s scripts/tests -p 'test_*.py'
