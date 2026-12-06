package guard

// System call numbers and the architecture's audit value, for the filter.
const (
	auditArch     = 0xC00000B7 // AUDIT_ARCH_AARCH64
	nrSocket      = 198
	nrConnect     = 203
	nrSendto      = 206
	nrSendmsg     = 211
	nrSendmmsg    = 269
	nrSeccomp     = 277
	nrIoUringInit = 425
	nrPidfdOpen   = 434
	nrPidfdGetfd  = 438
)
