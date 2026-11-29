// Minimal wxWidgets stand-in for src/os/unix/run.cpp. PWSRun::runcmd is a UI
// feature (the "Run command" field) and is never called by the core or the
// oracle; this stub deliberately does nothing rather than spawn a process.
#ifndef PWSORACLE_WXSTUB_PROCESS_H
#define PWSORACLE_WXSTUB_PROCESS_H
inline long wxExecute(const wchar_t *) { return 0; }
#endif
