/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * Lab driver of the DHCP snooper of rdkcentral/hotspot.
 *
 * CcspHotspot (hotspotfd.c) reads the snooper configuration from sysevent
 * and starts dhcp_snooper_init() in a thread. This driver sets the same
 * globals from the environment instead and starts the same thread. The
 * snooper code itself (dhcpsnooper.c) is the upstream file, unchanged.
 *
 * hotspotfd.c also opens rbus as "HotSpotPrivateClientDisable" and
 * registers the event Device.X_COMCAST-COM_GRE.Hotspot.RejectAssociatedClient,
 * which OneWifi subscribes to. The driver does the same. OneWifi tells
 * hotspotfd about an associated client through a TR-181 set that ends in
 * updateRssiForClient() (cosa_hotspot_dml.c); the driver takes the same
 * call from lines "assoc <ssid index> <rssi> <mac>" of the FIFO
 * SNOOP_CTL.
 *
 * A line "states" of the FIFO makes the driver print the number of
 * per-client DHCP states the snooper keeps (client_list of
 * dhcpsnooper.c): test equipment for hotspot-ts, which sends it only
 * while no packet is in flight (decision D-12 of the suite).
 *
 * Environment: SNOOP_QUEUES (number of NFQUEUE queues, from queue 1),
 * SNOOP_CIRCUIT (circuit ID of every queue), SNOOP_LOG_LEVEL (glog_level).
 */
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <rbus.h>
#include "dhcpsnooper.h"
#include "libHotspot.h"

bool gSnoopEnable = true;
bool gSnoopDebugEnabled = false;
bool gSnoopLogEnabled = false;
bool gSnoopCircuitEnabled = true;
bool gSnoopRemoteEnabled = true;
int gSnoopFirstQueueNumber = 1;
int gSnoopNumberOfQueues = 1;
int gSnoopNumberOfClients = 0;
int gSnoopMaxNumberOfClients = kSnoop_DefaultMaxNumberOfClients;
char gSnoopCircuitIDList[kSnoop_MaxCircuitIDs][kSnoop_MaxCircuitLen];
char gSnoopSyseventCircuitIDs[kSnoop_MaxCircuitIDs][kSnooper_circuit_id_len];
char gSnoopSSIDList[kSnoop_MaxCircuitIDs][kSnoop_MaxCircuitLen];
int gSnoopSSIDListInt[kSnoop_MaxCircuitIDs];
char gSnoopSyseventSSIDs[kSnoop_MaxCircuitIDs][kSnooper_circuit_id_len];
snooper_statistics_s *gpSnoop_Stats;
rbusHandle_t disassoc_rbus_handle;

/* The table of an XB8 with OneWifi (HotspotLib.c). */
vlanSyncData_s gVlanSyncData[] = {
    {"hotspot_open_2g", "wl0.3", "brlan2", 0x1, 5, 1},
    {"hotspot_open_5g", "wl1.3", "brlan3", 0x2, 6, 2},
    {"hotspot_secure_2g", "wl0.5", "brlan4", 0x4, 9, 3},
    {"hotspot_secure_5g", "wl1.5", "brlan5", 0x8, 10, 4},
    {"hotspot_open_6g", "wl2.3", "bropen6g", 0x16, 19, 46},
    {"hotspot_secure_6g", "wl2.5", "brsecure6g", 0x32, 21, 47},
};
int gVlanSyncDataSize = sizeof(gVlanSyncData) / sizeof(gVlanSyncData[0]);

extern unsigned int glog_level;
extern client_node_t *client_list;
void *dhcp_snooper_init(void *data);
void updateRssiForClient(char *pRemote_id, int rssi, int vap_index);

#define LAB_EVENT "Device.X_COMCAST-COM_GRE.Hotspot.RejectAssociatedClient"

static rbusError_t lab_sub_handler(rbusHandle_t handle, rbusEventSubAction_t action,
                                   const char *eventName, rbusFilter_t filter,
                                   int32_t interval, bool *autoPublish)
{
    (void)handle; (void)filter; (void)interval;
    *autoPublish = false;
    printf("snooper-lab: %s %s\n",
           action == RBUS_EVENT_ACTION_SUBSCRIBE ? "subscribe" : "unsubscribe", eventName);
    return RBUS_ERROR_SUCCESS;
}

static void lab_rbus_open(void)
{
    static rbusDataElement_t el[] = {
        {LAB_EVENT, RBUS_ELEMENT_TYPE_EVENT, {NULL, NULL, NULL, NULL, lab_sub_handler, NULL}}
    };
    int rc = rbus_open(&disassoc_rbus_handle, "HotSpotPrivateClientDisable");

    if (rc == RBUS_ERROR_SUCCESS)
        rc = rbus_regDataElements(disassoc_rbus_handle, 1, el);
    printf("snooper-lab: rbus %s (%d)\n", rc == RBUS_ERROR_SUCCESS ? "up" : "failed", rc);
}

static void *lab_ctl(void *arg)
{
    const char *path = arg;
    char line[128], mac[64];
    int ssid, rssi;
    FILE *f;

    for (;;) {
        if ((f = fopen(path, "r")) == NULL)
            return NULL;
        while (fgets(line, sizeof(line), f) != NULL) {
            if (sscanf(line, "assoc %d %d %63s", &ssid, &rssi, mac) == 3) {
                updateRssiForClient(mac, rssi, ssid);
                printf("snooper-lab: assoc %s ssid %d\n", mac, ssid);
            } else if (strncmp(line, "states", 6) == 0) {
                const client_node_t *n;
                unsigned int count = 0;

                for (n = client_list; n != NULL; n = n->next)
                    count++;
                printf("snooper-lab: states %u\n", count);
            }
        }
        fclose(f);
    }
}

int main(void)
{
    const char *v;
    pthread_t tid;
    int i;

    setvbuf(stdout, NULL, _IOLBF, 0);
    if ((v = getenv("SNOOP_QUEUES")) != NULL)
        gSnoopNumberOfQueues = atoi(v);
    if ((v = getenv("SNOOP_LOG_LEVEL")) != NULL)
        glog_level = (unsigned int)atoi(v);
    v = getenv("SNOOP_CIRCUIT");
    for (i = 0; i < kSnoop_MaxCircuitIDs; i++)
        snprintf(gSnoopCircuitIDList[i], sizeof(gSnoopCircuitIDList[i]), "%s",
                 v != NULL ? v : kSnoop_DefaultCircuitID);
    gpSnoop_Stats = calloc(1, sizeof(*gpSnoop_Stats));
    if (gpSnoop_Stats == NULL)
        return 1;
    lab_rbus_open();
    if ((v = getenv("SNOOP_CTL")) != NULL) {
        pthread_t ctl;

        mkfifo(v, 0600);
        pthread_create(&ctl, NULL, lab_ctl, (void *)v);
    }
    if (pthread_create(&tid, NULL, dhcp_snooper_init, NULL) != 0)
        return 1;
    printf("snooper-lab: started, %d queue(s)\n", gSnoopNumberOfQueues);
    pthread_join(tid, NULL);
    return 0;
}
