#include <omnetpp.h>
#include "helpers.h"
#include <map>
#include <sstream>
#include <string>

using namespace omnetpp;
using namespace std;

class DNS : public cSimpleModule {
  private:
    int addr = 0;
    int answer = 3;
  protected:
    void initialize() override {
        addr   = par("address");
        answer = par("answerAddr");
        EV_INFO << "[DNS Server 192.168.1." << addr << "] Initialized. Will answer any query with address: 192.168.1." << answer << "\n";
    }

    void handleMessage(cMessage *msg) override {
        EV_DETAIL << "[DNS Server 192.168.1." << addr << "] Received message '" << msg->getName() << "' kind=" << msg->getKind() << "\n";
        if (msg->getKind() == DNS_QUERY) {
            long src = SRC(msg); // Address of querying PC
            const char* qname = msg->par("qname").stringValue();
            EV_INFO << "[DNS Server 192.168.1." << addr << "] <<< Received DNS_QUERY from 192.168.1." << src << " for '" << qname << "'\n";

            int resolvedIP = answer;
            EV_INFO << "[DNS Server 192.168.1." << addr << "] >>> Sending DNS_RESPONSE to 192.168.1." << src << " for '" << qname << "' with Answer=192.168.1." << resolvedIP << "\n";

            auto *resp = mk("DNS_RESPONSE", DNS_RESPONSE, addr, src);
            resp->addPar("qname").setStringValue(qname);
            resp->addPar("answer").setLongValue(resolvedIP);
            send(resp, "ppp$o");
        } else {
            EV_WARN << "[DNS Server 192.168.1." << addr << "] Received unexpected message kind=" << msg->getKind() << "\n";
        }
        delete msg;
    }
};
Define_Module(DNS);
