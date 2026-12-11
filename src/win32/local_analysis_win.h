/* Windows embedded local analysis engine for Wazuh Hybrid Edge Agent.
 * Compiled ONLY on WIN32; has zero impact on Linux builds.
 */

#ifndef LOCAL_ANALYSIS_WIN_H
#define LOCAL_ANALYSIS_WIN_H

#ifdef WIN32

/* Initialize local rules/decoders, Active Response config, and worker thread */
int local_analysis_win_init(void);

/* Returns 1 if a message with this MQ type should be analyzed locally */
int local_analysis_win_should_intercept(char loc, const char *message);

/* Enqueue raw "loc:location:message" string for asynchronous local analysis */
int local_analysis_win_enqueue(const char *raw_msg);

/* Thread-safe forwarding of pre-formatted "A:<JSON>" alerts to Manager */
int win_send_raw_alert_to_manager(const char *msg);

#endif /* WIN32 */

#endif /* LOCAL_ANALYSIS_WIN_H */

