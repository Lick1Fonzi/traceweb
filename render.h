#ifndef RENDER_H
#define RENDER_H

#include <stdint.h>
#include "trace.h"

/* Returns a malloc'd NUL-terminated HTML string; caller must free(). */
char *render_html(uint32_t client_ip,
                  const trace_result_t *trace,
                  const host_list_t    *hosts);

#endif /* RENDER_H */
