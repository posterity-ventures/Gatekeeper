#!/bin/bash
kill %1 2>/dev/null
wait 2>/dev/null
echo "Server stopped."
