import streamlit as st
import feedparser
from datetime import datetime
from time import mktime

# Configure the look of the web page
st.set_page_config(page_title="Cyber Threat Intel", page_icon="🛡️", layout="centered")

# Our curated list of threat sources
THREAT_SOURCES = {
    "CISA Advisories": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "Krebs on Security": "https://krebsonsecurity.com/feed/",
    "Dark Reading": "https://www.darkreading.com/rss.xml",
    "Threatpost": "https://threatpost.com/feed/"
}

# The @st.cache_data decorator tells the app to remember the downloaded news for 1 hour (3600 seconds).
# This prevents the app from spamming the RSS feeds every time you click a button.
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

def main():
    st.title("🛡️ Threat Intelligence Dashboard")
    st.write("Aggregated cybersecurity news and advisories from top free sources.")

    # --- SIDEBAR FOR FILTERING ---
    st.sidebar.header("Filter Settings")
    all_source_names = list(THREAT_SOURCES.keys())
    
    # Allow the user to select which sources they want to see
    selected_sources = st.sidebar.multiselect(
        "Select Sources to Display:",
        options=all_source_names,
        default=all_source_names
    )

    # --- FETCH AND DISPLAY DATA ---
    with st.spinner("Fetching latest threat data..."):
        news_items = fetch_latest_cyber_news()

    if not news_items:
        st.warning("No news could be fetched at this time.")
        return

    # Count how many articles we are actually showing
    displayed_count = 0

    for item in news_items:
        # Only show the article if its source is selected in the sidebar
        if item['source'] in selected_sources:
            displayed_count += 1
            
            # Use Streamlit's layout features to make it look clean
            st.subheader(item['title'])
            st.markdown(f"**Source:** `{item['source']}` | **Published:** {item['date'].strftime('%Y-%m-%d %H:%M')}")
            st.markdown(f"[🔗 Read Full Advisory]({item['link']})")
            st.divider() # Adds a clean line between articles

    if displayed_count == 0:
        st.info("No articles match your current filter settings. Try selecting more sources in the sidebar.")

if __name__ == "__main__":
    main()