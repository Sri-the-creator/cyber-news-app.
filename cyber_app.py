import streamlit as st
import feedparser
import requests
from datetime import datetime
from time import mktime

# Configure the look of the web page
st.set_page_config(page_title="Cyber Threat Intel", page_icon="🛡️", layout="wide")

# --- DATA FETCHING FUNCTIONS ---

THREAT_SOURCES = {
    "CISA Advisories": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "Krebs on Security": "https://krebsonsecurity.com/feed/",
    "Dark Reading": "https://www.darkreading.com/rss.xml",
    "Threatpost": "https://threatpost.com/feed/"
}

@st.cache_data(ttl=3600)
def fetch_latest_cyber_news(max_articles=10):
    all_news = []
    for source_name, url in THREAT_SOURCES.items():
        try:
            feed = feedparser.parse(url)
            for entry in feed.entries[:max_articles]:
                if hasattr(entry, 'published_parsed') and entry.published_parsed:
                    dt = datetime.fromtimestamp(mktime(entry.published_parsed))
                else:
                    dt = datetime.now()

                all_news.append({
                    'source': source_name,
                    'title': entry.title,
                    'link': entry.link,
                    'date': dt
                })
        except Exception as e:
            st.error(f"Failed to fetch data from {source_name}: {e}")

    # Sort newest first
    all_news.sort(key=lambda x: x['date'], reverse=True)
    return all_news

@st.cache_data(ttl=3600)
def fetch_cisa_kev():
    """Fetches the official CISA KEV JSON feed."""
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        response = requests.get(url, timeout=10)
        response.raise_for_status()
        data = response.json()
        
        vulns = data.get('vulnerabilities', [])
        vulns.sort(key=lambda x: x.get('dateAdded', ''), reverse=True)
        return vulns
    except Exception as e:
        st.error(f"Failed to fetch CISA KEV data: {e}")
        return []

# --- MAIN UI ---

def main():
    st.title("🛡️ Threat Intelligence Dashboard")
    st.write("Aggregated cybersecurity news and actively exploited vulnerabilities.")

    # Create two tabs
    tab1, tab2 = st.tabs(["🗞️ Threat News & Advisories", "🚨 CISA KEV Catalog"])

    # === TAB 1: RSS NEWS FEED ===
    with tab1:
        st.sidebar.header("Filter Settings (News Tab)")
        all_source_names = list(THREAT_SOURCES.keys())
        
        selected_sources = st.sidebar.multiselect(
            "Select Sources to Display:",
            options=all_source_names,
            default=all_source_names
        )

        with st.spinner("Fetching latest threat data..."):
            news_items = fetch_latest_cyber_news()

        displayed_count = 0
        for item in news_items:
            if item['source'] in selected_sources:
                displayed_count += 1
                st.subheader(item['title'])
                st.markdown(f"**Source:** `{item['source']}` | **Published:** {item['date'].strftime('%Y-%m-%d %H:%M')}")
                st.markdown(f"[🔗 Read Full Advisory]({item['link']})")
                st.divider()

        if displayed_count == 0:
            st.info("No articles match your current filter settings.")

    # === TAB 2: CISA KEV CATALOG ===
    with tab2:
        st.subheader("Known Exploited Vulnerabilities")
        st.write("This tab pulls directly from the official CISA KEV API. Click the NVD link on any item to find the official vendor advisory and CVSS scores.")
        
        with st.spinner("Pulling KEV Database..."):
            kev_data = fetch_cisa_kev()
            
        if kev_data:
            search_term = st.text_input("🔍 Search by CVE, Vendor, or Product:", "").lower()
            
            filtered_kev = [
                v for v in kev_data 
                if search_term in v.get('cveID', '').lower() 
                or search_term in v.get('vendorProject', '').lower() 
                or search_term in v.get('product', '').lower()
            ]
            
            st.write(f"Showing **{len(filtered_kev)}** vulnerabilities.")
            
            # Display the top 50 results
            for vuln in filtered_kev[:50]:
                cve_id = vuln.get('cveID')
                notes = vuln.get('notes')
                
                with st.expander(f"🚨 {cve_id} - {vuln.get('vendorProject')} {vuln.get('product')} (Added: {vuln.get('dateAdded')})"):
                    st.markdown(f"**Vulnerability Name:** {vuln.get('vulnerabilityName')}")
                    st.markdown(f"**Description:** {vuln.get('shortDescription')}")
                    st.markdown(f"**Required Action:** `{vuln.get('requiredAction')}`")
                    st.markdown(f"**Due Date:** {vuln.get('dueDate')}")
                    
                    # --- NEW: Vendor Links and Notes ---
                    st.markdown("---") # Visual separator
                    
                    # Display CISA notes if they exist (often contains the patch link)
                    if notes:
                        # If the note is just a raw URL, format it nicely
                        if notes.startswith("http"):
                            st.markdown(f"**CISA Notes/Patch Link:** [🔗 Vendor Reference]({notes})")
                        else:
                            st.markdown(f"**CISA Notes:** {notes}")
                    
                    # Always provide the NVD pivot link
                    st.markdown(f"**Deep Dive:** [🔍 View {cve_id} on NIST NVD (Advisories, CVSS, Tech Details)](https://nvd.nist.gov/vuln/detail/{cve_id})")
        else:
            st.warning("Could not load KEV catalog.")

if __name__ == "__main__":
    main()
