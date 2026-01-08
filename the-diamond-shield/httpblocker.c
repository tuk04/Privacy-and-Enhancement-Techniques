#include <sys/param.h>
#include <sys/module.h>
#include <sys/kernel.h>
#include <sys/socket.h>
#include <sys/mbuf.h>
#include <sys/systm.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/ip_var.h>
#include <net/pfil.h>
#include <net/if.h>
#include <sys/libkern.h>

#define BLOCKED_HOST "blocked.com"
#define BLOCKED_HOST_LEN (sizeof(BLOCKED_HOST) - 1)

// Few Global variables
static pfil_hook_t http_hook = NULL;
static int dropped_packets = 0;
static int total_dropped_bytes = 0;

// Since I am using FreeBSD 13.4 version, I need to use pfil_packet_t
static pfil_return_t
httpblock(pfil_packet_t pkt, struct ifnet *ifp, int dir, void *arg, struct inpcb *inp)
{
    /*
        pfil_packet_t has members 
        	struct mbuf	**m;
    	    void		*mem;
	        uintptr_t	__ui;
        we can access the mbuf directly using the member m
    */

    struct mbuf **mp;
    mp = (pkt.m);  // using member m we get mbuf
    if(mp == NULL) return PFIL_CONSUMED; // allowing the packet

    struct mbuf *m;
    m = *mp;
    if(m == NULL) return PFIL_CONSUMED;

    int total_len = m->m_pkthdr.len;
    // checking if the packet fits in IP
    if(total_len < sizeof(struct ip)) return PFIL_CONSUMED; // Malformed packet - too small to be valid IP

    // checking we can safely acess the IP header or not
    if (m->m_len < sizeof(struct ip)) {
        if((m = m_pullup(m, sizeof(struct ip))) == NULL) {
            *mp = NULL;
            return PFIL_CONSUMED;
        }
        *mp = m; 
    }
    
    struct ip *ip = mtod(m, struct ip *);

    // checking if it is a valid ip header
    if(ip == NULL || ip->ip_v != IPVERSION) return PFIL_CONSUMED; // corrupt ip or invalid ip hence PFIL_CONSUMED

    if(ip->ip_p != IPPROTO_TCP) return PFIL_PASS; // Not TCP - let other protocols through

    int iphlen = ip->ip_hl << 2;
    if (iphlen < sizeof(struct ip) || iphlen > total_len) return PFIL_CONSUMED; 

    // checking we have enough spave for TCP header
    if(total_len<iphlen +sizeof(struct tcphdr)) return PFIL_CONSUMED; // Truncated TCP packet

    // Getting both IP and TCP headers
    if (m->m_len < iphlen + sizeof(struct tcphdr)) {
        if ((m = m_pullup(m, iphlen + sizeof(struct tcphdr))) == NULL) {
            *mp = NULL;
            return PFIL_CONSUMED;
        }
        *mp = m;
        ip = mtod(m, struct ip *); // Recalculating after pullup
    }


    struct tcphdr *th = (struct tcphdr *)((caddr_t)ip + iphlen);
    if(th == NULL) return PFIL_CONSUMED;

    // Checking for HTTP ports (80, 8080)
    u_int16_t dport = ntohs(th->th_dport);
    if (dport != 80 && dport != 8080) return PFIL_PASS; // Not HTTP traffic - let it through

    
    int tcphlen = th->th_off << 2;
    if (tcphlen < sizeof(struct tcphdr) || iphlen + tcphlen > total_len) return PFIL_CONSUMED;

    //Calculating payload length
    int packet_size = ntohs(ip->ip_len);
    int payload_len = packet_size - iphlen - tcphlen;

    // Skiping if no payload or payload too small
    if (payload_len <= BLOCKED_HOST_LEN) return PFIL_PASS;

    // Limit searching to avoid excessive memory usage (Doing this because my VM stuck once due to excessive memory usage)
    int search_len = min(payload_len, 512);
    int needed_len = iphlen + tcphlen + search_len;
    
    // Checking bounds
    if(needed_len>total_len) {
        search_len = total_len - iphlen - tcphlen;
        needed_len = total_len;
    }
    if(search_len<BLOCKED_HOST_LEN) return PFIL_PASS;

    // Pull up enough data for payload inspection
    if (m->m_len < needed_len) {
        if ((m = m_pullup(m, needed_len)) == NULL) {
            *mp = NULL;
            return PFIL_CONSUMED;
        }
        *mp = m;
        ip = mtod(m, struct ip *); // Recalculate after pullup
        th = (struct tcphdr *)((caddr_t)ip + iphlen);
    }

    char *payload;
    payload = (char *)((caddr_t)th + tcphlen);
    if (payload == NULL) return PFIL_CONSUMED; // Memory access error
    if (strnstr(payload, BLOCKED_HOST, search_len) != NULL) {
        dropped_packets++;
        total_dropped_bytes += packet_size;
        printf("httpblock: Blocked HTTP request to '%s' - Packet #%d, Size: %d bytes, Total dropped: %d bytes\n", 
               BLOCKED_HOST, dropped_packets, packet_size, total_dropped_bytes);
        m_freem(m);
        *mp = NULL;
        return PFIL_DROPPED;
    }

    return PFIL_PASS;
}

static int
httpblock_modevent(struct module *mod, int type, void *data)
{
    int error = 0;
    
    switch (type) {
    case MOD_LOAD: {
        struct pfil_hook_args pha;
        struct pfil_link_args pla;
        
        printf("httpblock: Initializing HTTP domain blocking\n");
        
        // Reseting counters
        dropped_packets = 0;
        total_dropped_bytes = 0;
        
        // Initialize hook arguments
        bzero(&pha, sizeof(pha));
        pha.pa_version = PFIL_VERSION;
        pha.pa_modname = "httpblock";
        pha.pa_type = PFIL_TYPE_IP4;
        pha.pa_func = httpblock;
        pha.pa_flags = PFIL_IN;
        pha.pa_rulname = "default";
        
        // Adding the hook
        http_hook = pfil_add_hook(&pha);
        if (http_hook == NULL) {
            printf("httpblock: ERROR - Failed to add pfil hook\n");
            return ENOMEM;
        }
        printf("httpblock: Hook added successfully\n");
        
        // Initializing link arguments
        bzero(&pla, sizeof(pla));
        pla.pa_version = PFIL_VERSION;
        pla.pa_headname = "inet";
        pla.pa_flags = PFIL_IN | PFIL_HOOKPTR;  // Hook incoming IPv4 packets, Use the pfil_head pointer provided in pla.pa_head (not the string name).
        pla.pa_hook = http_hook;
        
        // Linking the hook
        error = pfil_link(&pla);
        if (error != 0) {
            printf("httpblock: ERROR - pfil_link failed with error %d\n", error);
            pfil_remove_hook(http_hook);
            http_hook = NULL;
            return error;
        }
        
        printf("httpblock: Module loaded successfully - blocking requests to '%s'\n", BLOCKED_HOST);
        break;
    }
    
    case MOD_UNLOAD:
        printf("httpblock: Unloading module...\n");
        if (http_hook != NULL) {
            pfil_remove_hook(http_hook);
            http_hook = NULL;
            printf("httpblock: Hook removed\n");
        }
        printf("httpblock: Final statistics - Packets dropped: %d, Total bytes: %d\n", 
               dropped_packets, total_dropped_bytes);
        break;
        
    default:
        error = EOPNOTSUPP;
        break;
    }
    
    return error;
}

static moduledata_t httpblock_mod = {
    "httpblock",
    httpblock_modevent,
    NULL
};

DECLARE_MODULE(httpblock, httpblock_mod, SI_SUB_DRIVERS, SI_ORDER_ANY);