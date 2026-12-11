/* Windows embedded local analysis engine for Wazuh Hybrid Edge Agent.
 * Compiled ONLY on WIN32; placed under src/win32/ so Linux builds
 * (wildcard local-analysisd sources) are completely unaffected.
 */

#ifdef WIN32

#include "shared.h"
#include "local_analysis_win.h"
#include "local_rules_engine.h"
#include "local_decoder_engine.h"
#include "local_eventinfo.h"
#include "local_cleanevent.h"
#include "local_writer.h"
#include "local_ar_config.h"
#include "local_exec.h"
#include "local_ai_enricher.h"

static w_queue_t *win_local_analysis_queue = NULL;
static volatile int win_local_analysis_ready = 0;

static int cmp_str_ptr(const void *a, const void *b) {
    const char *sa = *(const char * const *)a;
    const char *sb = *(const char * const *)b;
    return strcmp(sa, sb);
}

static void win_load_xml_directory(const char *dir_path, int is_rule, OSList *log_msg) {
    char search_pattern[PATH_MAX];
    char file_path[PATH_MAX];
    WIN32_FIND_DATAA ffd;
    HANDLE hFind;
    char **files = NULL;
    size_t count = 0;
    size_t cap = 0;

    snprintf(search_pattern, sizeof(search_pattern), "%s\\*.xml", dir_path);
    hFind = FindFirstFileA(search_pattern, &ffd);
    if (hFind == INVALID_HANDLE_VALUE) {
        mwarn("wazuh-local-analysisd: Could not open directory '%s' (err=%lu)", dir_path, GetLastError());
        return;
    }

    do {
        if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            continue;
        }
        size_t len = strlen(ffd.cFileName);
        if (len <= 4 || _stricmp(ffd.cFileName + len - 4, ".xml") != 0) {
            continue;
        }

        if (count == cap) {
            size_t new_cap = cap ? cap * 2 : 32;
            os_realloc(files, new_cap * sizeof(char *), files);
            cap = new_cap;
        }
        os_strdup(ffd.cFileName, files[count]);
        count++;
    } while (FindNextFileA(hFind, &ffd) != 0);

    FindClose(hFind);

    if (count > 1) {
        qsort(files, count, sizeof(char *), cmp_str_ptr);
    }

    for (size_t i = 0; i < count; i++) {
        snprintf(file_path, sizeof(file_path), "%s/%s", dir_path, files[i]);
        if (is_rule) {
            minfo("wazuh-local-analysisd: Loading rule %s", file_path);
            if (Rules_OP_ReadRules(file_path, &os_analysisd_rulelist, NULL,
                                   &os_analysisd_last_events, &os_analysisd_decoder_store,
                                   log_msg, false) < 0) {
                merror("Cannot read rule %s", file_path);
            }
        } else {
            minfo("wazuh-local-analysisd: Loading decoder %s", file_path);
            if (ReadDecodeXML(file_path, &os_analysisd_decoderlist_pn,
                              &os_analysisd_decoderlist_nopn, &os_analysisd_decoder_store,
                              log_msg) < 0) {
                merror("Cannot read decoder %s", file_path);
            }
        }
        os_free(files[i]);
    }
    os_free(files);
}

static void win_process_single_event(char *msg) {
    if (!msg || !*msg) {
        return;
    }

    char *raw_copy = NULL;
    os_strdup(msg, raw_copy);

    Eventinfo *lf = NULL;
    os_calloc(1, sizeof(Eventinfo), lf);
    os_calloc(Config.decoder_order_size, sizeof(DynamicField), lf->fields);
    Zero_Eventinfo(lf);

    if (OS_CleanMSG(msg, lf) < 0) {
        w_free_event_info(lf);
        os_free(raw_copy);
        return;
    }

    if (Config.ai_only) {
        local_ai_enrich_event(lf, raw_copy);
        w_free_event_info(lf);
        os_free(raw_copy);
        return;
    }

    regex_matching decoder_match;
    memset(&decoder_match, 0, sizeof(regex_matching));

    DecodeEvent(lf, NULL, &decoder_match, os_analysisd_decoderlist_nopn);
    if (lf->program_name) {
        DecodeEvent(lf, NULL, &decoder_match, os_analysisd_decoderlist_pn);
    }

    RuleNode *rulenode_pt = OS_GetFirstRule();
    RuleInfo *matched_rule = NULL;

    if (rulenode_pt) {
        do {
            if (lf->decoder_info && rulenode_pt->ruleinfo->category != lf->decoder_info->type) {
                continue;
            }

            if (matched_rule = OS_CheckIfRuleMatch(lf, os_analysisd_last_events, NULL,
                                                   rulenode_pt, &decoder_match,
                                                   NULL, NULL, false, NULL), !matched_rule) {
                continue;
            }

            if (matched_rule->level == 0) {
                break;
            }

            if (matched_rule->alert_opts & DO_LOGALERT) {
                mdebug1("wazuh-local-analysisd: Detection successful for rule ID %d (level %d)",
                        matched_rule->sigid, matched_rule->level);
                write_local_alert(matched_rule, lf->full_log ? lf->full_log : raw_copy, lf->location);
            }

            if (matched_rule->ar) {
                minfo("wazuh-local-analysisd: Rule %d has AR attached!", matched_rule->sigid);
                for (int i = 0; matched_rule->ar[i]; i++) {
                    active_response *ar = matched_rule->ar[i];
                    minfo("wazuh-local-analysisd: Triggering AR: %s", ar->name);
                    local_OS_Exec(ar, lf, matched_rule, raw_copy);
                }
            } else {
                mdebug2("wazuh-local-analysisd: Rule %d has NO AR attached.", matched_rule->sigid);
            }

            if (matched_rule->sid_prev_matched) {
                OSListNode *node;
                w_mutex_lock(&matched_rule->mutex);
                if (node = OSList_AddData(matched_rule->sid_prev_matched, lf), !node) {
                    merror("Unable to add data to sig list.");
                } else {
                    lf->sid_node_to_delete = node;
                }
                w_mutex_unlock(&matched_rule->mutex);
            } else if (matched_rule->group_prev_matched) {
                unsigned int j = 0;
                OSListNode *node;

                w_mutex_lock(&matched_rule->mutex);
                os_calloc(matched_rule->group_prev_matched_sz, sizeof(OSListNode *), lf->group_node_to_delete);
                while (j < matched_rule->group_prev_matched_sz) {
                    if (node = OSList_AddData(matched_rule->group_prev_matched[j], lf), !node) {
                        merror("Unable to add data to grp list.");
                    } else {
                        lf->group_node_to_delete[j] = node;
                    }
                    j++;
                }
                w_mutex_unlock(&matched_rule->mutex);
            }

            lf->queue_added = 1;
            OS_AddEvent(lf, os_analysisd_last_events);
            break;
        } while ((rulenode_pt = rulenode_pt->next) != NULL);
    }

    /* AI enrichment hook for events that did not generate a static rule alert */
    if (!Config.rule_only && (!matched_rule || !(matched_rule->alert_opts & DO_LOGALERT))) {
        local_ai_enrich_event(lf, raw_copy);
    }

    if (!lf->queue_added) {
        w_free_event_info(lf);
    }

    os_free(raw_copy);
}

static DWORD WINAPI win_local_analysis_thread(__attribute__((unused)) LPVOID arg) {
    minfo("wazuh-local-analysisd: Windows embedded analysis worker thread started.");

    while (1) {
        char *raw_msg = (char *)queue_pop_ex(win_local_analysis_queue);
        if (raw_msg) {
            mdebug2("wazuh-local-analysisd: Processing Windows event: %s", raw_msg);
            win_process_single_event(raw_msg);
            os_free(raw_msg);
        }
    }

    return 0;
}

int local_analysis_win_init(void) {
    /* Ensure shared directory exists before writing DEFAULTAR (shared/ar.conf) */
    _mkdir(SHAREDCFG_DIR);

    minfo("wazuh-local-analysisd: Initializing Windows embedded engine...");
    if (local_ar_config_init(OSSECCONF) < 0) {
        mwarn("wazuh-local-analysisd: Could not load Active Response config from %s", OSSECCONF);
    }

    minfo("wazuh-local-analysisd: Detection mode: %s",
          Config.ai_only ? "AI-ONLY (Static rules bypassed)" :
          (Config.rule_only ? "RULE-ONLY (AI disabled)" : "HYBRID (Static rules + AI)"));

    if (!Config.ai_only) {
        minfo("wazuh-local-analysisd: Loading XML decoders and rules...");
        OSList *log_msg = OSList_Create();

        OS_CreateOSDecoderList();
        OS_CreateRuleList();

        if (_access("shared/ruleset/decoders", 0) == 0) {
            win_load_xml_directory("shared/ruleset/decoders", 0, log_msg);
            if (_access("shared/etc/decoders", 0) == 0) {
                win_load_xml_directory("shared/etc/decoders", 0, log_msg);
            }
        } else if (_access("ruleset/decoders", 0) == 0) {
            win_load_xml_directory("ruleset/decoders", 0, log_msg);
            if (_access("etc/decoders", 0) == 0) {
                win_load_xml_directory("etc/decoders", 0, log_msg);
            }
        } else {
            mwarn("wazuh-local-analysisd: No decoder directory found (shared/ruleset/decoders or ruleset/decoders).");
        }

        SetDecodeXML(log_msg, &os_analysisd_decoder_store,
                     &os_analysisd_decoderlist_nopn, &os_analysisd_decoderlist_pn);

        os_calloc(1, sizeof(EventList), os_analysisd_last_events);
        OS_CreateEventList(256, os_analysisd_last_events);

        if (_access("shared/ruleset/rules", 0) == 0) {
            win_load_xml_directory("shared/ruleset/rules", 1, log_msg);
            if (_access("shared/etc/rules", 0) == 0) {
                win_load_xml_directory("shared/etc/rules", 1, log_msg);
            }
        } else if (_access("ruleset/rules", 0) == 0) {
            win_load_xml_directory("ruleset/rules", 1, log_msg);
            if (_access("etc/rules", 0) == 0) {
                win_load_xml_directory("etc/rules", 1, log_msg);
            }
        } else {
            mwarn("wazuh-local-analysisd: No rules directory found (shared/ruleset/rules or ruleset/rules).");
        }

        _setlevels(OS_GetFirstRule(), 0);
        minfo("wazuh-local-analysisd: Successfully initialized Windows Rules and Decoders.");
    } else {
        minfo("wazuh-local-analysisd: AI-ONLY mode active, skipping XML decoders and rules loading.");
    }

    win_local_analysis_queue = queue_init(OS_SIZE_4096);
    if (!win_local_analysis_queue) {
        merror("wazuh-local-analysisd: Failed to initialize event queue.");
        return -1;
    }

    win_local_analysis_ready = 1;
    w_create_thread(NULL, 0, win_local_analysis_thread, NULL, 0, NULL);

    return 0;
}

int local_analysis_win_should_intercept(char loc, const char *message) {
    if (!win_local_analysis_ready || !win_local_analysis_queue) {
        return 0;
    }

    /* Never re-intercept pre-analyzed alerts forwarded with A: prefix */
    if (message && message[0] == 'A' && message[1] == ':') {
        return 0;
    }

    /* Intercept security log queues; keep control/sync queues (syscheck/syscollector/sca/dbsync) pass-through */
    switch (loc) {
        case LOCALFILE_MQ:
        case SYSLOG_MQ:
        case HOSTINFO_MQ:
        case ROOTCHECK_MQ:
        case WIN_EVT_MQ:
            return 1;
        default:
            return 0;
    }
}

int local_analysis_win_enqueue(const char *raw_msg) {
    if (!win_local_analysis_ready || !win_local_analysis_queue || !raw_msg) {
        return -1;
    }

    char *copy = NULL;
    os_strdup(raw_msg, copy);

    if (queue_push_ex(win_local_analysis_queue, copy) < 0) {
        mdebug2("wazuh-local-analysisd: Windows event queue full, discarding message.");
        os_free(copy);
        return 0;
    }

    return 0;
}

#endif /* WIN32 */

