from dnslib import DNSRecord, DNSHeader, DNSBuffer, DNSQuestion, RR, QTYPE, RCODE
from socket import socket, SOCK_DGRAM, AF_INET

"""
There are 13 root servers defined at https://www.iana.org/domains/root/servers
"""

dns_cache = {}

ROOT_SERVER = "199.7.83.42"    # ICANN Root Server
DNS_PORT = 53

# Global caches for root and tld layers
root_cache = {}
tld_cache = {}

def get_dns_record(udp_socket, domain: str, parent_server: str, record_type):
    q = DNSRecord.question(domain, qtype=record_type)
    q.header.rd = 0   # Recursion Desired?  NO
    print("DNS query", repr(q))
    udp_socket.sendto(q.pack(), (parent_server, DNS_PORT))
    pkt, _ = udp_socket.recvfrom(8192)
    buff = DNSBuffer(pkt)

    """
    RFC1035 Section 4.1 Format

    The top level format of DNS message is divided into five sections:
    1. Header
    2. Question
    3. Answer
    4. Authority
    5. Additional
    """

    header = DNSHeader.parse(buff)
    print("DNS header", repr(header))
    if q.header.id != header.id:
        print("Unmatched transaction")
        return
    if header.rcode != RCODE.NOERROR:
        print("Query failed")
        return

    # Initializing lists to store the repsonses
    answers, authorities, additions = [], [], []

    # Parse the question section #2
    for k in range(header.q):
        q = DNSQuestion.parse(buff)
        print(f"Question-{k} {repr(q)}")

    # Parse the answer section #3
    for k in range(header.a):
        a = RR.parse(buff)
        answers.append(a)
        print(f"Answer-{k} {repr(a)}")
        if a.rtype == QTYPE.A:
            print("IP address")

    # Parse the authority section #4
    for k in range(header.auth):
        auth = RR.parse(buff)
        authorities.append(auth)
        print(f"Authority-{k} {repr(auth)}")

    # Parse the additional section #5
    for k in range(header.ar):
        adr = RR.parse(buff)
        additions.append(adr)
        print(f"Additional-{k} {repr(adr)} Name: {adr.rname}")

    # Return the reponses
    return {'answers': answers, 'authorities': authorities, 'additional': additions}

def handle_root_layer(sock, domain, root_server):
    print(f"Querying root server '{root_server}' for TLD of domain '{domain}'")
    tld = domain.split('.')[-1] 
    return get_dns_record(sock, tld, root_server, "NS")

def handle_tld_layer(sock, domain, tld_server):
    print(f"Querying TLD server '{tld_server}' for second-level domain of '{domain}'")
    sld = '.'.join(domain.split('.')[-2:]) 
    return get_dns_record(sock, sld, tld_server, "NS")

def handle_auth_layer(sock, domain, auth_server):
    print(f"Querying authoritative server '{auth_server}' for domain '{domain}'")
    return get_dns_record(sock, domain, auth_server, "A")

def resolve_domain(domain_name):
    """
    Iterative domain name resolver with layer handling.
    """
    sock = socket(AF_INET, SOCK_DGRAM)
    current_server = ROOT_SERVER
    query_domain = domain_name
    server_type = "root"

    try:
        while True:
            # Check cache first
            cache_key = f"{query_domain}"
            if cache_key in dns_cache:
                print(f"Found {query_domain} in cache: {dns_cache[cache_key]}")
                return dns_cache[cache_key]

            # Check layer caches
            if server_type == "root":
                tld = query_domain.split('.')[-1]
                if tld in root_cache:
                    print(f"Found {tld} in root cache: {root_cache[tld]}")
                    current_server = root_cache[tld]
                    server_type = "tld"
                    # Since we found the cache we can just move on
                    continue
            elif server_type == "tld":
                sld = '.'.join(query_domain.split('.')[-2:])
                if sld in tld_cache:
                    print(f"Found {sld} in TLD cache: {tld_cache[sld]}")
                    current_server = tld_cache[sld]
                    server_type = "auth" 
                    # Since we found the cache we can just move on
                    continue

            # Query the current server based on the server type
            if server_type == "root":
                print(f"Using root server '{current_server}' to resolve domain '{query_domain}'")
                response = handle_root_layer(sock, query_domain, current_server)
                server_type = "tld"  
            elif server_type == "tld":
                print(f"Using TLD server '{current_server}' to resolve domain '{query_domain}'")
                if current_server in root_cache.values():
                    print(f"TLD server '{current_server}' obtained from root cache")
                else:
                    print(f"TLD server '{current_server}' obtained from root server")
                response = handle_tld_layer(sock, query_domain, current_server)
                server_type = "auth"
            else:
                print(f"Using authoritative server '{current_server}' to resolve domain '{query_domain}'")
                if current_server in tld_cache.values():
                    print(f"Authoritative server '{current_server}' obtained from TLD cache")
                else:
                    print(f"Authoritative server '{current_server}' obtained from TLD server")
                response = handle_auth_layer(sock, query_domain, current_server)

            if not response:
                print(f"No response from {current_server}")
                return None

            # Check if we got the final answer
            if response['answers']:
                for answer in response['answers']:
                    if answer.rtype == QTYPE.A:
                        ip_address = str(answer.rdata)
                        print(f"Resolved IP address for '{query_domain}': {ip_address} (got from from authoritative server)")
                        dns_cache[cache_key] = ip_address
                        return ip_address
                    elif answer.rtype == QTYPE.CNAME:
                        cname_target = str(answer.rdata).rstrip('.')
                        print(f"Domain '{query_domain}' has an alias (CNAME): '{cname_target}'")
                        # Restart resolution for the CNAME target
                        query_domain = cname_target
                        current_server = ROOT_SERVER
                        server_type = "root"
                        # Exit the loop to restart resolution
                        break
                # Restart the resolution loop for the CNAME  
                continue  

            # Handle referrals
            if response['authorities']:
                next_server_ip = None
                for additional in response['additional']:
                    if additional.rtype == QTYPE.A:
                        additional_name = str(additional.rname).rstrip('.')
                        for auth in response['authorities']:
                            auth_name = str(auth.rdata).rstrip('.')
                            if additional_name == auth_name:
                                next_server_ip = str(additional.rdata)
                                break
                        if next_server_ip:
                            break

                if not next_server_ip:
                    # Resolve NS records to IPs if no A records are found
                    for auth in response['authorities']:
                        ns_name = str(auth.rdata).rstrip('.')
                        print(f"Resolving NS {ns_name}")
                        next_server_ip = resolve_domain(ns_name)
                        if next_server_ip:
                            break

                if next_server_ip:
                    current_server = next_server_ip
                    print(f"Following referral to next server: {current_server}")

                    # Update layer-specific caches
                    if server_type == "tld":
                        root_cache[tld] = current_server
                    elif server_type == "auth":
                        tld_cache[sld] = current_server
                else:
                    print("No IP found for nameserver referral")
                    return None
            else:
                print("No authorities found")
                return None

    except Exception as e:
        print(f"Error during resolution: {e}")
        return None
    finally:
        sock.close()

    return None

def list_cache():
    if not dns_cache:
        print("Cache is empty.")
    else:
        for idx, (key, value) in enumerate(dns_cache.items(), start=1):
            print(f"{idx}. {key} -> {value}")

def clear_cache():
    if not dns_cache:
        print("Cache is already empty.")
    else:
        dns_cache.clear()
        print("Cache cleared.")

def remove_cache_entry(index):
    try:
        key = list(dns_cache.keys())[index - 1]
        del dns_cache[key]
        print(f"Removed cache entry {index}.")
    except IndexError:
        print("Invalid cache entry index.")

def print_resolution_info(domain_name, ip_address):
    """
    Print the required informational output
    """
    print(f"\nCompleted {domain_name}")
    if ip_address:
        print(f"IP address: {ip_address}")
    else:
        print("Failed")

if __name__ == '__main__':
    """
    Main program loop
    """

    while True:
        try:
            domain_name = input("Enter a domain name or .exit > ").strip()

            if domain_name.lower() == '.exit':
                break
            
            if domain_name.lower() == '.list':
                list_cache()
                continue

            if domain_name.lower() == '.clear':
                clear_cache()
                continue

            if '.remove' in domain_name.lower():
                try:
                    _, index = domain_name.split()
                    remove_cache_entry(int(index))
                except ValueError:
                    print("Invalid command format. Use .remove N")
                continue

            if not domain_name:
                continue

            # Resolve the domain
            print(f"\nResolving: {domain_name}")
            ip_address = resolve_domain(domain_name)

            if ip_address:
                print(f"\nFinal result: {domain_name} -> {ip_address}")
                print_resolution_info(domain_name, ip_address)
            else:
                print(f"\nFailed: {domain_name}")

        # If the user presses control C
        except KeyboardInterrupt:
            print("\nStopping...")
            break
        # If any other exceptions happen
        except Exception as e:
            print(f"Error: {e}")