"""
URL Feature Extractor for Phishing Detection
Extracts 31 features from a given URL for the ML model
"""

import re
import urllib.parse
import socket
import ssl
from datetime import datetime
import numpy as np
import pandas as pd
from typing import Dict, List


class URLFeatureExtractor:
    """
    Extracts phishing detection features from URLs
    """
    
    def __init__(self, url: str):
        self.url = url
        self.parsed_url = urllib.parse.urlparse(url) if self._is_valid_url(url) else None
        self.domain = self._extract_domain()
        self.features = {}
    
    def _is_valid_url(self, url: str) -> bool:
        """Check if URL is valid"""
        try:
            result = urllib.parse.urlparse(url)
            return all([result.scheme, result.netloc])
        except:
            return False
    
    def _extract_domain(self) -> str:
        """Extract domain from URL"""
        if self.parsed_url:
            return self.parsed_url.netloc.replace('www.', '')
        return ""
    
    def extract_all_features(self) -> Dict:
        """Extract all 31 features"""
        if not self.parsed_url:
            return self._get_default_features()
        
        return {
            'having_IP_Address': self.has_ip_address(),
            'URL_Length': self.url_length(),
            'Shortining_Service': self.has_url_shortener(),
            'having_At_Symbol': self.has_at_symbol(),
            'double_slash_redirecting': self.has_double_slash(),
            'Prefix_Suffix': self.has_prefix_suffix(),
            'having_Sub_Domain': self.has_subdomain(),
            'SSLfinal_State': self.has_ssl(),
            'Domain_registeration_length': self.domain_registration_length(),
            'Favicon': self.has_favicon(),
            'port': self.has_suspicious_port(),
            'HTTPS_token': self.https_in_domain(),
            'Request_URL': self.request_url_match(),
            'URL_of_Anchor': self.anchor_url_match(),
            'Links_in_tags': self.suspicious_links_in_tags(),
            'SFH': self.server_form_handler(),
            'Submitting_to_email': self.submit_to_email(),
            'Abnormal_URL': self.abnormal_url(),
            'Redirect': self.has_redirect(),
            'on_mouseover': self.on_mouseover_event(),
            'RightClick': self.right_click_disabled(),
            'popUpWidnow': self.pop_up_window(),
            'Iframe': self.has_iframe(),
            'age_of_domain': self.domain_age(),
            'DNSRecord': self.has_dns_record(),
            'web_traffic': self.web_traffic(),
            'Page_Rank': self.page_rank(),
            'Google_Index': self.google_index(),
            'Links_pointing_to_page': self.backlinks_count(),
            'Statistical_report': self.statistical_report(),
        }
    
    def has_ip_address(self) -> int:
        """Check if URL has IP address instead of domain"""
        ip_pattern = r'(\d{1,3}\.){3}\d{1,3}'
        if re.search(ip_pattern, self.parsed_url.netloc):
            return -1  # Phishing indicator
        return 1
    
    def url_length(self) -> int:
        """Check URL length (long URLs are suspicious)"""
        if len(self.url) < 54:
            return 1
        elif len(self.url) < 75:
            return 0
        else:
            return -1
    
    def has_url_shortener(self) -> int:
        """Check if URL uses shortening service"""
        shorteners = ['bit.ly', 'tinyurl', 'ow.ly', 'short.link', 'buff.ly', 'adf.ly']
        for shortener in shorteners:
            if shortener in self.url:
                return -1
        return 1
    
    def has_at_symbol(self) -> int:
        """Check if URL contains @ symbol (phishing indicator)"""
        if '@' in self.parsed_url.netloc:
            return -1
        return 1
    
    def has_double_slash(self) -> int:
        """Check for // in domain"""
        if '//' in self.parsed_url.path:
            return -1
        return 1
    
    def has_prefix_suffix(self) -> int:
        """Check for - (dash) in domain"""
        if '-' in self.domain:
            return -1
        return 1
    
    def has_subdomain(self) -> int:
        """Check number of subdomains"""
        parts = self.domain.split('.')
        if len(parts) < 3:
            return 1
        elif len(parts) == 3:
            return 0
        else:
            return -1
    
    def has_ssl(self) -> int:
        """Check if URL has HTTPS"""
        if self.parsed_url.scheme == 'https':
            return 1
        return -1
    
    def domain_registration_length(self) -> int:
        """Check domain registration/expiry length"""
        # Simulated - would need real WHOIS data
        # Short registration is suspicious
        return 1
    
    def has_favicon(self) -> int:
        """Check if favicon exists (simulated)"""
        # Real implementation would fetch the page
        return 1
    
    def has_suspicious_port(self) -> int:
        """Check for suspicious ports"""
        suspicious_ports = [80, 8080, 8000, 3000, 5000]
        port = self.parsed_url.port
        if port and port in suspicious_ports:
            return -1
        return 1
    
    def https_in_domain(self) -> int:
        """Check if HTTPS appears in domain name"""
        if 'https' in self.parsed_url.netloc.lower():
            return -1
        return 1
    
    def request_url_match(self) -> int:
        """Check if external objects are requested (simulated)"""
        return 1
    
    def anchor_url_match(self) -> int:
        """Check anchor URLs (simulated)"""
        return 1
    
    def suspicious_links_in_tags(self) -> int:
        """Check for suspicious links in meta/script tags (simulated)"""
        return 1
    
    def server_form_handler(self) -> int:
        """Check form submission handler (simulated)"""
        return 1
    
    def submit_to_email(self) -> int:
        """Check if form submits to email (simulated)"""
        return 1
    
    def abnormal_url(self) -> int:
        """Check for abnormal URL patterns"""
        if self.parsed_url.scheme not in ['http', 'https']:
            return -1
        return 1
    
    def has_redirect(self) -> int:
        """Check for redirects (simulated)"""
        return 1
    
    def on_mouseover_event(self) -> int:
        """Check for onmouseover events (needs page content)"""
        return 1
    
    def right_click_disabled(self) -> int:
        """Check if right-click is disabled (needs page content)"""
        return 1
    
    def pop_up_window(self) -> int:
        """Check for popup windows (needs page content)"""
        return 1
    
    def has_iframe(self) -> int:
        """Check for iframe tags (needs page content)"""
        return 1
    
    def domain_age(self) -> int:
        """Estimate domain age"""
        # Simulated - would need WHOIS data
        return 1
    
    def has_dns_record(self) -> int:
        """Check if DNS record exists"""
        try:
            socket.gethostbyname(self.domain)
            return 1
        except:
            return -1
    
    def web_traffic(self) -> int:
        """Check web traffic rank (simulated)"""
        return 1
    
    def page_rank(self) -> int:
        """Check Google PageRank (simulated)"""
        return 1
    
    def google_index(self) -> int:
        """Check if indexed by Google (simulated)"""
        return 1
    
    def backlinks_count(self) -> int:
        """Check backlinks count (simulated)"""
        return 1
    
    def statistical_report(self) -> int:
        """Check statistical reports (simulated)"""
        return 1
    
    def _get_default_features(self) -> Dict:
        """Return default features for invalid URL"""
        return {
            'having_IP_Address': -1,
            'URL_Length': -1,
            'Shortining_Service': -1,
            'having_At_Symbol': -1,
            'double_slash_redirecting': -1,
            'Prefix_Suffix': -1,
            'having_Sub_Domain': -1,
            'SSLfinal_State': -1,
            'Domain_registeration_length': -1,
            'Favicon': -1,
            'port': -1,
            'HTTPS_token': -1,
            'Request_URL': -1,
            'URL_of_Anchor': -1,
            'Links_in_tags': -1,
            'SFH': -1,
            'Submitting_to_email': -1,
            'Abnormal_URL': -1,
            'Redirect': -1,
            'on_mouseover': -1,
            'RightClick': -1,
            'popUpWidnow': -1,
            'Iframe': -1,
            'age_of_domain': -1,
            'DNSRecord': -1,
            'web_traffic': -1,
            'Page_Rank': -1,
            'Google_Index': -1,
            'Links_pointing_to_page': -1,
            'Statistical_report': -1,
        }
    
    def get_feature_dataframe(self) -> pd.DataFrame:
        """Return features as DataFrame for model prediction"""
        features = self.extract_all_features()
        # Order features according to schema
        feature_order = [
            'having_IP_Address', 'URL_Length', 'Shortining_Service', 'having_At_Symbol',
            'double_slash_redirecting', 'Prefix_Suffix', 'having_Sub_Domain', 'SSLfinal_State',
            'Domain_registeration_length', 'Favicon', 'port', 'HTTPS_token', 'Request_URL',
            'URL_of_Anchor', 'Links_in_tags', 'SFH', 'Submitting_to_email', 'Abnormal_URL',
            'Redirect', 'on_mouseover', 'RightClick', 'popUpWidnow', 'Iframe', 'age_of_domain',
            'DNSRecord', 'web_traffic', 'Page_Rank', 'Google_Index', 'Links_pointing_to_page',
            'Statistical_report'
        ]
        
        df = pd.DataFrame([[features[key] for key in feature_order]], columns=feature_order)
        return df
