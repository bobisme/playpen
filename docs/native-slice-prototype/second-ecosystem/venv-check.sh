# usage: run from the root of a copy of the forge repository, as run.sh's cmd or under control.sh.
# Question: can a toolchain directory be bound at another path inside the sandbox? Three ways a
# Python project reaches its interpreter and its installed packages. Throwaway spike code.
echo "== 1. interpreter through mise"
mise exec -- python -c 'import sys; print("mise python:", sys.executable, sys.version.split()[0])'
echo "exit: $?"
echo "== 2. the project's virtual environment, used directly"
echo "link: $(readlink .venv/bin/python)"
.venv/bin/python -c 'import sys, jsonschema, PIL; print("venv python:", sys.executable, "pillow", PIL.__version__)'
echo "exit: $?"
echo "== 3. uv run, offline and locked"
mise exec -- uv run --offline --locked python -c 'import sys, jsonschema, PIL; print("uv run python:", sys.executable, "pillow", PIL.__version__)'
echo "exit: $?"
echo "== venv link afterwards: $(readlink .venv/bin/python)"
