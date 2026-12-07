#!/bin/sh
run() {
  label="$1"; path="$2"
  printf '%-28s ' "$label"
  "$path" 2>&1
  echo " rc=$?"
}

cp /tmp/probe  /usr/bin/p_unsigned;      chmod +x /usr/bin/p_unsigned
cp /tmp/probe2 /private/var/tmp/p_s_tmp; chmod +x /private/var/tmp/p_s_tmp
cp /tmp/probe2 /var/mobile/p_s_mob;      chmod +x /var/mobile/p_s_mob
mkdir -p /usr/local/bin
cp /tmp/probe2 /usr/local/bin/p_s_local; chmod +x /usr/local/bin/p_s_local
cp /tmp/probe2 /var/root/p_s_root;       chmod +x /var/root/p_s_root

echo "--- 1 unsigned @ /usr/bin ---";      run unsigned_usrbin /usr/bin/p_unsigned
echo "--- 2 adhoc    @ /private/var/tmp ---"; run adhoc_vartmp /private/var/tmp/p_s_tmp
echo "--- 3 adhoc    @ /var/mobile ---";  run adhoc_varmobile /var/mobile/p_s_mob
echo "--- 4 adhoc    @ /usr/local/bin ---"; run adhoc_usrlocalbin /usr/local/bin/p_s_local
echo "--- 5 adhoc    @ /var/root ---";     run adhoc_varroot /var/root/p_s_root
rm -f /usr/bin/p_unsigned /private/var/tmp/p_s_tmp /var/mobile/p_s_mob /usr/local/bin/p_s_local /var/root/p_s_root
