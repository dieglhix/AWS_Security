#!/bin/bash

# AWS All-in-One Cost Report Generator
# Uses ONLY AWS CLI built-in features - no jq required!

# Configuration
DAYS=30
PROFILE="${AWS_PROFILE:-default}"
OUTPUT_FILE="aws_cost_report_$(date +%Y%m%d_%H%M%S).html"

# Colors for terminal output
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m'

# Date calculations
END_DATE=$(date +%Y-%m-%d)
START_DATE=$(date -d "$DAYS days ago" +%Y-%m-%d)
CURRENT_MONTH_START=$(date +%Y-%m-01)
YESTERDAY=$(date -d "yesterday" +%Y-%m-%d)

echo -e "${BLUE}AWS Cost Report Generator${NC}"
echo -e "${BLUE}=========================${NC}"
echo -e "Generating report for: $START_DATE to $END_DATE"

# Check if AWS CLI is installed
if ! command -v aws &> /dev/null; then
    echo -e "${YELLOW}Error: AWS CLI not installed${NC}"
    exit 1
fi

# Initialize HTML report
cat > "$OUTPUT_FILE" << 'HTML_START'
<!DOCTYPE html>
<html>
<head>
    <title>AWS Cost Report</title>
    <meta charset="utf-8">
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            line-height: 1.6;
            color: #333;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background-color: #f5f5f5;
        }
        .header {
            background: linear-gradient(135deg, #FF9500 0%, #FF5E3A 100%);
            color: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 30px;
            box-shadow: 0 5px 15px rgba(0,0,0,0.1);
        }
        .header h1 {
            margin: 0;
            font-size: 2.5em;
        }
        .summary-cards {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        .card {
            background: white;
            padding: 25px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            transition: transform 0.2s;
        }
        .card:hover {
            transform: translateY(-5px);
            box-shadow: 0 5px 20px rgba(0,0,0,0.15);
        }
        .card h3 {
            margin-top: 0;
            color: #FF9500;
            font-size: 0.9em;
            text-transform: uppercase;
            letter-spacing: 1px;
        }
        .card .amount {
            font-size: 2.2em;
            font-weight: bold;
            color: #333;
            margin: 10px 0;
        }
        .card .label {
            color: #666;
            font-size: 0.9em;
        }
        .section {
            background: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 20px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        .section h2 {
            color: #333;
            border-bottom: 3px solid #FF9500;
            padding-bottom: 10px;
            margin-bottom: 20px;
        }
        table {
            width: 100%;
            border-collapse: collapse;
        }
        th, td {
            text-align: left;
            padding: 15px;
            border-bottom: 1px solid #e9ecef;
        }
        th {
            background-color: #f8f9fa;
            font-weight: 600;
            color: #495057;
            text-transform: uppercase;
            font-size: 0.85em;
            letter-spacing: 0.5px;
        }
        tr:hover {
            background-color: #f8f9fa;
        }
        .cost-bar {
            background-color: #e9ecef;
            height: 20px;
            border-radius: 10px;
            overflow: hidden;
            margin: 5px 0;
        }
        .cost-bar-fill {
            background: linear-gradient(90deg, #FF9500, #FF5E3A);
            height: 100%;
            border-radius: 10px;
            transition: width 0.5s ease;
        }
        .trend {
            display: inline-block;
            padding: 5px 10px;
            border-radius: 20px;
            font-size: 0.85em;
            font-weight: bold;
        }
        .trend-positive {
            background-color: #d4f8d4;
            color: #28a745;
        }
        .trend-negative {
            background-color: #f8d7da;
            color: #dc3545;
        }
        .chart-container {
            margin: 20px 0;
            padding: 20px;
            background: #f8f9fa;
            border-radius: 10px;
        }
        .simple-chart {
            display: flex;
            align-items: flex-end;
            height: 200px;
            gap: 10px;
            padding: 20px 0;
        }
        .chart-bar {
            flex: 1;
            background: linear-gradient(to top, #FF9500, #FF5E3A);
            border-radius: 5px 5px 0 0;
            position: relative;
            min-height: 20px;
            transition: all 0.3s;
        }
        .chart-bar:hover {
            opacity: 0.8;
        }
        .chart-label {
            position: absolute;
            bottom: -25px;
            left: 0;
            right: 0;
            text-align: center;
            font-size: 11px;
            color: #666;
        }
        .chart-value {
            position: absolute;
            top: -20px;
            left: 0;
            right: 0;
            text-align: center;
            font-size: 11px;
            font-weight: bold;
        }
        .footer {
            text-align: center;
            padding: 20px;
            color: #666;
            font-size: 0.9em;
            margin-top: 40px;
        }
        .alert {
            padding: 15px;
            margin: 20px 0;
            border-radius: 5px;
        }
        .alert-info {
            background-color: #d1ecf1;
            color: #0c5460;
            border-left: 4px solid #0c5460;
        }
        .alert-success {
            background-color: #d4edda;
            color: #155724;
            border-left: 4px solid #28a745;
        }
    </style>
</head>
<body>
    <div class="header">
        <h1>AWS Cost Report</h1>
        <p>Generated on: DATE_PLACEHOLDER</p>
        <p>Period: PERIOD_PLACEHOLDER</p>
    </div>
HTML_START

# Replace placeholders
sed -i "s/DATE_PLACEHOLDER/$(date)/g" "$OUTPUT_FILE"
sed -i "s/PERIOD_PLACEHOLDER/$START_DATE to $END_DATE/g" "$OUTPUT_FILE"

echo -e "${GREEN}✓ HTML framework created${NC}"

# Get total costs using AWS CLI --query
echo -e "\n${BLUE}Fetching total costs...${NC}"
TOTAL_COST=$(aws ce get-cost-and-usage \
    --time-period Start=$START_DATE,End=$END_DATE \
    --granularity MONTHLY \
    --metrics UnblendedCost \
    --profile "$PROFILE" \
    --query 'sum(ResultsByTime[*].Total.UnblendedCost.Amount)' \
    --output text 2>/dev/null || echo "0")

# Current month costs
CURRENT_MONTH_COST=$(aws ce get-cost-and-usage \
    --time-period Start=$CURRENT_MONTH_START,End=$END_DATE \
    --granularity MONTHLY \
    --metrics UnblendedCost \
    --profile "$PROFILE" \
    --query 'ResultsByTime[0].Total.UnblendedCost.Amount' \
    --output text 2>/dev/null || echo "0")

# Yesterday's cost
YESTERDAY_COST=$(aws ce get-cost-and-usage \
    --time-period Start=$YESTERDAY,End=$END_DATE \
    --granularity DAILY \
    --metrics UnblendedCost \
    --profile "$PROFILE" \
    --query 'ResultsByTime[0].Total.UnblendedCost.Amount' \
    --output text 2>/dev/null || echo "0")

# Forecast
FORECAST_START=$(date -d "tomorrow" +%Y-%m-%d)
FORECAST_END=$(date -d "30 days" +%Y-%m-%d)
FORECAST=$(aws ce get-cost-forecast \
    --time-period Start=$FORECAST_START,End=$FORECAST_END \
    --metric UNBLENDED_COST \
    --granularity MONTHLY \
    --profile "$PROFILE" \
    --query 'Total.Amount' \
    --output text 2>/dev/null || echo "0")

# Format numbers with commas
format_number() {
    printf "%'.2f" $1 2>/dev/null || echo "0.00"
}

# Add summary cards
cat >> "$OUTPUT_FILE" << HTML_SUMMARY
    <div class="summary-cards">
        <div class="card">
            <h3>Total Cost</h3>
            <div class="amount">\$$(format_number $TOTAL_COST)</div>
            <div class="label">Last $DAYS days</div>
        </div>
        <div class="card">
            <h3>Current Month</h3>
            <div class="amount">\$$(format_number $CURRENT_MONTH_COST)</div>
            <div class="label">Month to date</div>
        </div>
        <div class="card">
            <h3>Yesterday's Cost</h3>
            <div class="amount">\$$(format_number $YESTERDAY_COST)</div>
            <div class="label">24-hour cost</div>
        </div>
        <div class="card">
            <h3>30-Day Forecast</h3>
            <div class="amount">\$$(format_number $FORECAST)</div>
            <div class="label">Projected cost</div>
        </div>
    </div>
HTML_SUMMARY

echo -e "${GREEN}✓ Summary cards added${NC}"

# Get top services
echo -e "\n${BLUE}Analyzing top services...${NC}"
cat >> "$OUTPUT_FILE" << 'HTML_SERVICES_START'
    <div class="section">
        <h2>Top Services by Cost</h2>
        <table>
            <thead>
                <tr>
                    <th>Service</th>
                    <th>Cost</th>
                    <th>Visual</th>
                </tr>
            </thead>
            <tbody>
HTML_SERVICES_START

# Get service data and find max cost for scaling
MAX_SERVICE_COST=0
TEMP_FILE="/tmp/aws_services_$$.tmp"

aws ce get-cost-and-usage \
    --time-period Start=$START_DATE,End=$END_DATE \
    --granularity MONTHLY \
    --metrics UnblendedCost \
    --group-by Type=DIMENSION,Key=SERVICE \
    --profile "$PROFILE" \
    --query 'ResultsByTime[*].Groups[*].[Keys[0],Metrics.UnblendedCost.Amount]' \
    --output text 2>/dev/null | \
while read service cost; do
    echo "$service|$cost" >> "$TEMP_FILE"
    if (( $(echo "$cost > $MAX_SERVICE_COST" | bc -l) )); then
        MAX_SERVICE_COST=$cost
    fi
done

# Sort and get top 10
sort -t'|' -k2 -rn "$TEMP_FILE" 2>/dev/null | head -10 | while IFS='|' read service cost; do
    if [ -n "$service" ] && [ -n "$cost" ]; then
        # Calculate percentage for bar width
        if [ -f "$TEMP_FILE.max" ]; then
            MAX_COST=$(cat "$TEMP_FILE.max")
        else
            MAX_COST=$cost
            echo $MAX_COST > "$TEMP_FILE.max"
        fi
        
        BAR_WIDTH=$(echo "scale=0; ($cost / $MAX_COST) * 100" | bc -l 2>/dev/null || echo "0")
        
        cat >> "$OUTPUT_FILE" << HTML_SERVICE_ROW
                <tr>
                    <td>$service</td>
                    <td>\$$(format_number $cost)</td>
                    <td style="width: 40%;">
                        <div class="cost-bar">
                            <div class="cost-bar-fill" style="width: ${BAR_WIDTH}%;"></div>
                        </div>
                    </td>
                </tr>
HTML_SERVICE_ROW
    fi
done

# Clean up temp files
rm -f "$TEMP_FILE" "$TEMP_FILE.max"

cat >> "$OUTPUT_FILE" << 'HTML_SERVICES_END'
            </tbody>
        </table>
    </div>
HTML_SERVICES_END

echo -e "${GREEN}✓ Service breakdown added${NC}"

# Get daily trend for last 7 days
echo -e "\n${BLUE}Analyzing daily trends...${NC}"
SEVEN_DAYS_AGO=$(date -d "7 days ago" +%Y-%m-%d)

cat >> "$OUTPUT_FILE" << 'HTML_DAILY_START'
    <div class="section">
        <h2>Daily Cost Trend (Last 7 Days)</h2>
        <div class="chart-container">
            <div class="simple-chart">
HTML_DAILY_START

# Get daily costs and find max for scaling
DAILY_COSTS=$(aws ce get-cost-and-usage \
    --time-period Start=$SEVEN_DAYS_AGO,End=$END_DATE \
    --granularity DAILY \
    --metrics UnblendedCost \
    --profile "$PROFILE" \
    --query 'ResultsByTime[*].[TimePeriod.Start,Total.UnblendedCost.Amount]' \
    --output text 2>/dev/null)

MAX_DAILY_COST=$(echo "$DAILY_COSTS" | awk '{print $2}' | sort -rn | head -1)

echo "$DAILY_COSTS" | while read date cost; do
    if [ -n "$date" ] && [ -n "$cost" ]; then
        # Calculate bar height as percentage
        BAR_HEIGHT=$(echo "scale=0; ($cost / $MAX_DAILY_COST) * 100" | bc -l 2>/dev/null || echo "20")
        FORMATTED_COST=$(format_number $cost)
        SHORT_DATE=$(date -d "$date" +"%m/%d")
        
        cat >> "$OUTPUT_FILE" << HTML_DAY_BAR
                <div class="chart-bar" style="height: ${BAR_HEIGHT}%;">
                    <div class="chart-value">\$${FORMATTED_COST}</div>
                    <div class="chart-label">${SHORT_DATE}</div>
                </div>
HTML_DAY_BAR
    fi
done

cat >> "$OUTPUT_FILE" << 'HTML_DAILY_END'
            </div>
        </div>
    </div>
HTML_DAILY_END

echo -e "${GREEN}✓ Daily trend added${NC}"

# Check for linked accounts
echo -e "\n${BLUE}Checking for linked accounts...${NC}"
ACCOUNT_COUNT=$(aws ce get-cost-and-usage \
    --time-period Start=$START_DATE,End=$END_DATE \
    --granularity MONTHLY \
    --metrics UnblendedCost \
    --group-by Type=DIMENSION,Key=LINKED_ACCOUNT \
    --profile "$PROFILE" \
    --query 'length(ResultsByTime[0].Groups)' \
    --output text 2>/dev/null || echo "0")

if [ "$ACCOUNT_COUNT" -gt "1" ]; then
    cat >> "$OUTPUT_FILE" << 'HTML_ACCOUNTS_START'
    <div class="section">
        <h2>Costs by Account</h2>
        <table>
            <thead>
                <tr>
                    <th>Account ID</th>
                    <th>Cost</th>
                </tr>
            </thead>
            <tbody>
HTML_ACCOUNTS_START

    aws ce get-cost-and-usage \
        --time-period Start=$START_DATE,End=$END_DATE \
        --granularity MONTHLY \
        --metrics UnblendedCost \
        --group-by Type=DIMENSION,Key=LINKED_ACCOUNT \
        --profile "$PROFILE" \
        --query 'ResultsByTime[0].Groups[*].[Keys[0],Metrics.UnblendedCost.Amount]' \
        --output text 2>/dev/null | \
    sort -k2 -rn | \
    while read account cost; do
        if [ -n "$account" ] && [ -n "$cost" ]; then
            cat >> "$OUTPUT_FILE" << HTML_ACCOUNT_ROW
                <tr>
                    <td>$account</td>
                    <td>\$$(format_number $cost)</td>
                </tr>
HTML_ACCOUNT_ROW
        fi
    done

    cat >> "$OUTPUT_FILE" << 'HTML_ACCOUNTS_END'
            </tbody>
        </table>
    </div>
HTML_ACCOUNTS_END
    echo -e "${GREEN}✓ Account breakdown added${NC}"
fi

# Get savings recommendations
echo -e "\n${BLUE}Checking for cost optimization opportunities...${NC}"
RI_SAVINGS=$(aws ce get-reservation-purchase-recommendation \
    --service EC2 \
    --account-scope PAYER \
    --lookback-period-in-days THIRTY_DAYS \
    --term-in-years ONE_YEAR \
    --payment-option NO_UPFRONT \
    --profile "$PROFILE" \
    --query 'Metadata.TotalEstimatedMonthlySavingsAmount' \
    --output text 2>/dev/null || echo "0")

if (( $(echo "$RI_SAVINGS > 0" | bc -l) )); then
    cat >> "$OUTPUT_FILE" << HTML_RECOMMENDATIONS
    <div class="section">
        <h2>💰 Cost Optimization Opportunities</h2>
        <div class="alert alert-success">
            <strong>Reserved Instances:</strong> You could save approximately <strong>\$$(format_number $RI_SAVINGS)</strong> per month by purchasing Reserved Instances.
            <br><br>
            Run <code>aws ce get-reservation-purchase-recommendation</code> for detailed recommendations.
        </div>
    </div>
HTML_RECOMMENDATIONS
    echo -e "${GREEN}✓ Recommendations added${NC}"
fi

# Add footer
cat >> "$OUTPUT_FILE" << 'HTML_END'
    <div class="footer">
        <p>AWS Cost Report - Generated using AWS CLI only (no external dependencies)</p>
        <p>For more details, visit AWS Cost Explorer in the AWS Console</p>
    </div>
</body>
</html>
HTML_END

echo -e "\n${GREEN}✅ Report generation complete!${NC}"
echo -e "${GREEN}📄 Report saved to: ${NC}$OUTPUT_FILE"
echo -e "${BLUE}📊 Open in your browser to view the report${NC}"

# Try to open in browser
if command -v xdg-open &> /dev/null; then
    xdg-open "$OUTPUT_FILE" 2>/dev/null &
elif command -v open &> /dev/null; then
    open "$OUTPUT_FILE" 2>/dev/null &
elif command -v start &> /dev/null; then
    start "$OUTPUT_FILE" 2>/dev/null &
fi

# Also create a simple text summary
echo -e "\n${BLUE}Quick Summary:${NC}"
echo -e "Total Cost (${DAYS} days): \$$(format_number $TOTAL_COST)"
echo -e "Current Month: \$$(format_number $CURRENT_MONTH_COST)"
echo -e "Yesterday: \$$(format_number $YESTERDAY_COST)"
echo -e "30-Day Forecast: \$$(format_number $FORECAST)"