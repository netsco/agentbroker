// Minimal wxWidgets stand-in (see intl.h). The Pugi XML processors pass _("...")
// straight to Format(StringX&, const TCHAR *fmt, ...), so a wide literal is all
// that is needed.
#ifndef PWSORACLE_WXSTUB_WX_H
#define PWSORACLE_WXSTUB_WX_H
#include "intl.h"
#ifndef _
#define _(s) L##s
#endif
#endif
