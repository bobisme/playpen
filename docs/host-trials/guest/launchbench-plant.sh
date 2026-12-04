#!/bin/sh
# bn-njc9's planted negative, installed at /usr/local/bin/playpen: 0.12 s
# before each native launch, then the same binary, installed group-only
# too, so its own-copy path still runs.
case " $* " in
*" --profile native "*) sleep 0.12 ;;
esac
exec /usr/local/lib/playpen-plant/playpen "$@"
