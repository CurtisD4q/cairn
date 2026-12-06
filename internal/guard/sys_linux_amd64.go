package guard

// System call numbers and the architecture's audit value, for the filter.
const (
	auditArch     = 0xC000003E // AUDIT_ARCH_X86_64
	nrSocket      = 41
	nrConnect     = 42
	nrSendto      = 44
	nrSendmsg     = 46
	nrSendmmsg    = 307
	nrSeccomp     = 317
	nrIoUringInit = 425
	nrPidfdOpen   = 434
	nrPidfdGetfd  = 438
)
