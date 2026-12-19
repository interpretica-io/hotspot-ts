/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * Lab stand-in of source/HotspotApi/libHotspot.h. The DHCP snooper takes
 * only vlanSyncData_s from it; the real header pulls in webconfig, PSM and
 * syscfg. The struct is the upstream one (Copyright 2018 RDK Management,
 * Apache-2.0), field for field.
 */
#ifndef LAB_LIBHOTSPOT_H
#define LAB_LIBHOTSPOT_H
#include <stdbool.h>
typedef struct {
    char *vapName;
    char *vapInterface;
    char *bridgeName;
    char  bitVal;
    int   ssidIdx;
    int   queue_num;
} vlanSyncData_s;
#endif
