#!/bin/bash

# Server Hardening Script
# This script automates user creation, SSH hardening, and CrowdSec installation

set -e  # Exit on error

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Function to print colored output
print_success() {
    echo -e "${GREEN}✓ $1${NC}"
}

print_error() {
    echo -e "${RED}✗ $1${NC}"
}

print_info() {
    echo -e "${YELLOW}ℹ $1${NC}"
}

# Function to ask yes/no questions
ask_continue() {
    while true; do
        read -p "$(echo -e ${YELLOW}"$1 (y/n): "${NC})" yn
        case $yn in
            [Yy]* ) return 0;;
            [Nn]* ) return 1;;
            * ) echo "Please answer yes or no.";;
        esac
    done
}

# Check if script is run as root
if [[ $EUID -ne 0 ]]; then
   print_error "This script must be run as root (use sudo)"
   exit 1
fi

print_info "=== Server Hardening Script ==="
echo ""

# ============================================
# STEP 1: Create New User
# ============================================
if ask_continue "Do you want to create a new user?"; then
    read -p "Enter username: " NEW_USER
    
    if id "$NEW_USER" &>/dev/null; then
        print_info "User $NEW_USER already exists, skipping creation..."
    else
        # Create user with home directory and bash shell
        useradd -m -s /bin/bash "$NEW_USER"
        print_success "User $NEW_USER created"
        
        # Set password
        echo "Set password for $NEW_USER:"
        passwd "$NEW_USER"
        print_success "Password set for $NEW_USER"
    fi
    
    # Add to sudo group
    if ask_continue "Do you want to add $NEW_USER to sudo group?"; then
        usermod -aG sudo "$NEW_USER"
        print_success "$NEW_USER added to sudo group"
    fi
else
    print_info "Skipping user creation"
fi

# ============================================
# STEP 2: SSH Key Setup
# ============================================
if ask_continue "Do you want to set up SSH keys for a user?"; then
    read -p "Enter username for SSH key setup (default: $NEW_USER): " SSH_USER
    SSH_USER=${SSH_USER:-$NEW_USER}
    
    if ! id "$SSH_USER" &>/dev/null; then
        print_error "User $SSH_USER does not exist"
    else
        USER_HOME=$(eval echo ~$SSH_USER)
        SSH_DIR="$USER_HOME/.ssh"
        AUTH_KEYS="$SSH_DIR/authorized_keys"
        
        # Create .ssh directory if it doesn't exist
        if [ ! -d "$SSH_DIR" ]; then
            mkdir -p "$SSH_DIR"
            print_success "Created $SSH_DIR directory"
        fi
        
        # Add public key
        echo ""
        print_info "Paste your SSH public key (the contents of your id_ed25519.pub or similar):"
        print_info "Press Enter when done, then Ctrl+D to finish input"
        echo ""
        
        # Read multiline input
        PUBLIC_KEY=$(cat)
        
        if [ -n "$PUBLIC_KEY" ]; then
            echo "$PUBLIC_KEY" >> "$AUTH_KEYS"
            print_success "SSH public key added to $AUTH_KEYS"
            
            # Set correct permissions
            chown -R "$SSH_USER:$SSH_USER" "$SSH_DIR"
            chmod 700 "$SSH_DIR"
            chmod 600 "$AUTH_KEYS"
            print_success "Permissions set correctly"
        else
            print_error "No public key provided, skipping..."
        fi
    fi
else
    print_info "Skipping SSH key setup"
fi

# ============================================
# STEP 3: SSH Hardening
# ============================================
if ask_continue "Do you want to harden SSH configuration?"; then
    SSHD_CONFIG="/etc/ssh/sshd_config"
    CLOUD_CONFIG="/etc/ssh/sshd_config.d/50-cloud-init.conf"
    
    print_info "Backing up SSH config to ${SSHD_CONFIG}.backup"
    cp "$SSHD_CONFIG" "${SSHD_CONFIG}.backup"
    
    # Function to update or add SSH config option
    update_ssh_config() {
        local config_file=$1
        local option=$2
        local value=$3
        
        if grep -q "^#*${option}" "$config_file"; then
            sed -i "s/^#*${option}.*/${option} ${value}/" "$config_file"
        else
            echo "${option} ${value}" >> "$config_file"
        fi
    }
    
    # Disable root login
    if ask_continue "Disable root login via SSH?"; then
        update_ssh_config "$SSHD_CONFIG" "PermitRootLogin" "no"
        print_success "Root login disabled"
    fi
    
    # Disable password authentication
    if ask_continue "Disable password authentication (SSH keys only)?"; then
        update_ssh_config "$SSHD_CONFIG" "PasswordAuthentication" "no"
        update_ssh_config "$SSHD_CONFIG" "PubkeyAuthentication" "yes"
        print_success "Password authentication disabled, public key enabled"
        
        print_error "WARNING: Make sure you can login with SSH keys before disconnecting!"
    fi
    
    # Additional hardening
    if ask_continue "Apply additional SSH hardening settings?"; then
        update_ssh_config "$SSHD_CONFIG" "PermitEmptyPasswords" "no"
        update_ssh_config "$SSHD_CONFIG" "ChallengeResponseAuthentication" "no"
        update_ssh_config "$SSHD_CONFIG" "MaxAuthTries" "3"
        update_ssh_config "$SSHD_CONFIG" "LoginGraceTime" "60"
        update_ssh_config "$SSHD_CONFIG" "X11Forwarding" "no"
        update_ssh_config "$SSHD_CONFIG" "AllowTcpForwarding" "no"
        update_ssh_config "$SSHD_CONFIG" "Protocol" "2"
        print_success "Additional hardening applied"
    fi
    
    # Handle cloud-init config
    if [ -f "$CLOUD_CONFIG" ]; then
        print_info "Found cloud-init SSH config at $CLOUD_CONFIG"
        if ask_continue "Update cloud-init config to match hardening settings?"; then
            cp "$CLOUD_CONFIG" "${CLOUD_CONFIG}.backup"
            update_ssh_config "$CLOUD_CONFIG" "PasswordAuthentication" "no"
            update_ssh_config "$CLOUD_CONFIG" "PermitRootLogin" "no"
            print_success "Cloud-init config updated"
        fi
    fi
    
    # Change SSH port (optional)
    if ask_continue "Do you want to change the SSH port from 22?"; then
        read -p "Enter new SSH port (e.g., 2222): " NEW_PORT
        if [[ "$NEW_PORT" =~ ^[0-9]+$ ]] && [ "$NEW_PORT" -ge 1024 ] && [ "$NEW_PORT" -le 65535 ]; then
            update_ssh_config "$SSHD_CONFIG" "Port" "$NEW_PORT"
            print_success "SSH port changed to $NEW_PORT"
            print_error "IMPORTANT: Update your firewall to allow port $NEW_PORT before disconnecting!"
        else
            print_error "Invalid port number, skipping..."
        fi
    fi
    
    # Test SSH config
    print_info "Testing SSH configuration..."
    if sshd -t; then
        print_success "SSH configuration is valid"
        
        if ask_continue "Restart SSH service to apply changes?"; then
            systemctl restart ssh
            print_success "SSH service restarted"
            print_error "IMPORTANT: Test your SSH connection in a NEW terminal before closing this one!"
        fi
    else
        print_error "SSH configuration test failed! Restoring backup..."
        cp "${SSHD_CONFIG}.backup" "$SSHD_CONFIG"
        if [ -f "${CLOUD_CONFIG}.backup" ]; then
            cp "${CLOUD_CONFIG}.backup" "$CLOUD_CONFIG"
        fi
        print_error "Configuration restored. Please check settings manually."
    fi
else
    print_info "Skipping SSH hardening"
fi

# ============================================
# STEP 4: Install CrowdSec
# ============================================
if ask_continue "Do you want to install CrowdSec (fail2ban successor)?"; then
    print_info "Installing CrowdSec..."
    
    # Add repository
    if ! command -v cscli &> /dev/null; then
        print_info "Adding CrowdSec repository..."
        curl -s https://packagecloud.io/install/repositories/crowdsec/crowdsec/script.deb.sh | bash
        
        # Install CrowdSec
        apt update
        apt install -y crowdsec
        print_success "CrowdSec installed"
    else
        print_info "CrowdSec already installed"
    fi
    
    # Install firewall bouncer
    if ask_continue "Install CrowdSec firewall bouncer?"; then
        apt install -y crowdsec-firewall-bouncer-iptables
        print_success "Firewall bouncer installed"
        
        # Generate API key
        print_info "Generating API key for bouncer..."
        BOUNCER_KEY=$(cscli bouncers add firewall-bouncer -o raw)
        
        if [ -n "$BOUNCER_KEY" ]; then
            # Update bouncer config
            BOUNCER_CONFIG="/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml"
            if [ -f "$BOUNCER_CONFIG" ]; then
                sed -i "s/api_key:.*/api_key: $BOUNCER_KEY/" "$BOUNCER_CONFIG"
                print_success "Bouncer configured with API key"
            fi
        fi
    fi
    
    # Install SSH collection
    if ask_continue "Install SSH protection collection?"; then
        cscli collections install crowdsecurity/sshd
        print_success "SSH collection installed"
    fi
    
    # Install Linux collection (system-wide protection)
    if ask_continue "Install Linux protection collection?"; then
        cscli collections install crowdsecurity/linux
        print_success "Linux collection installed"
    fi
    
    # Enable and start services
    systemctl enable crowdsec
    systemctl start crowdsec
    systemctl enable crowdsec-firewall-bouncer
    systemctl start crowdsec-firewall-bouncer
    print_success "CrowdSec services enabled and started"
    
    # Show status
    print_info "CrowdSec status:"
    cscli metrics
    
    print_info "To view blocked IPs, run: sudo cscli decisions list"
    print_info "To view alerts, run: sudo cscli alerts list"
else
    print_info "Skipping CrowdSec installation"
fi

# ============================================
# STEP 5: Setup UFW Firewall (Optional)
# ============================================
if ask_continue "Do you want to set up UFW firewall?"; then
    if ! command -v ufw &> /dev/null; then
        apt install -y ufw
        print_success "UFW installed"
    fi
    
    # Get SSH port
    SSH_PORT=$(grep "^Port" /etc/ssh/sshd_config | awk '{print $2}')
    SSH_PORT=${SSH_PORT:-22}
    
    print_info "Configuring UFW..."
    ufw default deny incoming
    ufw default allow outgoing
    ufw allow "$SSH_PORT"/tcp comment 'SSH'
    
    if ask_continue "Allow HTTP (port 80)?"; then
        ufw allow 80/tcp comment 'HTTP'
    fi
    
    if ask_continue "Allow HTTPS (port 443)?"; then
        ufw allow 443/tcp comment 'HTTPS'
    fi
    
    print_error "WARNING: About to enable UFW. Make sure SSH port $SSH_PORT is allowed!"
    if ask_continue "Enable UFW firewall now?"; then
        ufw --force enable
        print_success "UFW enabled"
        ufw status verbose
    fi
else
    print_info "Skipping UFW setup"
fi

# ============================================
# Summary
# ============================================
echo ""
print_success "=== Server Hardening Complete ==="
echo ""
print_info "Summary of changes:"
echo "  - User management completed"
echo "  - SSH hardening applied"
echo "  - Security tools installed"
echo ""
print_error "IMPORTANT REMINDERS:"
echo "  1. Test SSH connection in a NEW terminal before closing this one"
echo "  2. Keep your SSH private key safe"
echo "  3. Regularly update your system: sudo apt update && sudo apt upgrade"
echo "  4. Monitor CrowdSec alerts: sudo cscli alerts list"
echo ""
print_info "Configuration backups created with .backup extension"
print_info "Review logs at: /var/log/auth.log"
echo ""