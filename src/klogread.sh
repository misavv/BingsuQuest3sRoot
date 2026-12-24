#!/system/bin/sh
# Print the leaked x28 register values from the kernel log (one count per
# unique address), then a separator, then how many process_preds warnings
# showed up. The host script parses the x28 line and ignores the rest.
logcat -b kernel -d | grep -o "x28: [0-9a-f]*" | sort | uniq -c | head -10
echo ---
logcat -b kernel -d | grep -c "process_preds"
