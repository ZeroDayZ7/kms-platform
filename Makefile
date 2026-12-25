.DEFAULT_GOAL := all

include make/common.mk
include make/build.mk
include make/test.mk
include make/docker.mk
include make/database.mk
include make/audit.mk
include make/ceremony.mk
include make/dev.mk