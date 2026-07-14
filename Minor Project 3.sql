/*
=====================================================================
RedFlag Fraud Detection Submission
Student: N Mirthula | Batch: DA-DS-1
=====================================================================
*/

USE redflag;

-- =====================================================================
-- PATTERN 1: VELOCITY FRAUD
-- Signature: A single user_id with 30 or more distinct transactions on any one calendar date.
-- Expected suspects: About 45-55 user-days flagged.
-- =====================================================================
SELECT 
    user_id, 
    DATE(txn_time) AS attack_date, 
    COUNT(*) AS daily_txn_count
FROM transactions
GROUP BY user_id, DATE(txn_time)
HAVING COUNT(*) >= 30
ORDER BY daily_txn_count DESC;


-- =====================================================================
-- PATTERN 2: ROUND-AMOUNT CLUSTERING
-- Signature: A single user_id with 15+ transactions where amount is exactly round.
-- Expected suspects: Exactly 25.
-- =====================================================================
SELECT 
    user_id, 
    COUNT(*) AS round_txn_count
FROM transactions
WHERE amount IN (100.00, 200.00, 500.00, 1000.00, 2000.00, 5000.00, 10000.00)
GROUP BY user_id
HAVING COUNT(*) >= 15
ORDER BY round_txn_count DESC;


-- =====================================================================
-- PATTERN 3: CARD TESTING
-- Signature: A single user_id with 30+ transactions under 10 in a single day.
-- Expected suspects: Exactly 20.
-- =====================================================================
SELECT 
    user_id, 
    DATE(txn_time) AS testing_date, 
    COUNT(*) AS micro_txn_count
FROM transactions
WHERE amount < 10.00
GROUP BY user_id, DATE(txn_time)
HAVING COUNT(*) >= 30
ORDER BY micro_txn_count DESC;


-- =====================================================================
-- PATTERN 4: FAILED-THEN-SUCCEEDED PAIRS
-- Signature: A user_id with 20+ pairs where a FAILED transaction is followed within 2 minutes by a SUCCESS transaction of the same amount.
-- Expected suspects: Exactly 25.
-- =====================================================================
SELECT 
    t1.user_id, 
    COUNT(*) AS rapid_retry_pair_count
FROM transactions t1
INNER JOIN transactions t2 ON t1.user_id = t2.user_id 
    AND t1.amount = t2.amount
    AND t1.status = 'FAILED'
    AND t2.status = 'SUCCESS'
    AND t2.txn_time > t1.txn_time
    AND TIMESTAMPDIFF(MINUTE, t1.txn_time, t2.txn_time) <= 2
GROUP BY t1.user_id
HAVING COUNT(*) >= 20
ORDER BY rapid_retry_pair_count DESC;


-- =====================================================================
-- PATTERN 5: ODD-HOUR CONCENTRATION
-- Signature: A user_id where 80% or more of their transactions occur between 2 AM and 5 AM, and they have at least 30 total transactions.
-- Expected suspects: Exactly 20.
-- =====================================================================
SELECT 
    user_id, 
    COUNT(*) AS total_txns,
    SUM(CASE WHEN HOUR(txn_time) BETWEEN 2 AND 4 THEN 1 ELSE 0 END) AS odd_hour_txns
FROM transactions
GROUP BY user_id
HAVING COUNT(*) >= 30 
   AND (SUM(CASE WHEN HOUR(txn_time) BETWEEN 2 AND 4 THEN 1 ELSE 0 END) / COUNT(*)) >= 0.80
ORDER BY total_txns DESC;


-- =====================================================================
-- PATTERN 6: MULE ACCOUNTS
-- Signature: A user with 5+ instances where a CREDIT is followed within 30 minutes by a DEBIT of at least 70% of the credit amount.
-- Expected suspects: Exactly 30.
-- =====================================================================
SELECT 
    t1.user_id, 
    COUNT(*) AS mule_transfer_count
FROM transactions t1
INNER JOIN transactions t2 ON t1.user_id = t2.user_id
    AND t1.txn_type = 'CREDIT'
    AND t2.txn_type = 'DEBIT'
    AND t2.txn_time > t1.txn_time
    AND TIMESTAMPDIFF(MINUTE, t1.txn_time, t2.txn_time) <= 30
    AND t2.amount >= (0.70 * t1.amount)
GROUP BY t1.user_id
HAVING COUNT(*) >= 5
ORDER BY mule_transfer_count DESC;


-- =====================================================================
-- PATTERN 7: REFUND ABUSE
-- Signature: A user with 20+ total transactions AND a refund ratio (REFUNDS/TOTAL) greater than 40%.
-- Expected suspects: 24-25.
-- =====================================================================
SELECT 
    user_id, 
    COUNT(*) AS total_txns,
    SUM(CASE WHEN txn_type = 'REFUND' THEN 1 ELSE 0 END) AS total_refunds
FROM transactions
GROUP BY user_id
HAVING COUNT(*) >= 20 
   AND (SUM(CASE WHEN txn_type = 'REFUND' THEN 1 ELSE 0 END) / COUNT(*)) > 0.40
ORDER BY total_txns DESC;


-- =====================================================================
-- PATTERN 8: MERCHANT COLLUSION
-- Signature: A merchant where the top 5 users by volume account for more than 60% of the merchant's total transaction value.
-- Expected suspects: Exactly 15 merchants.
-- =====================================================================
WITH merchant_user_volumes AS (
    SELECT merchant_id, user_id, SUM(amount) AS user_volume
    FROM transactions
    GROUP BY merchant_id, user_id
),
ranked_merchant_users AS (
    SELECT 
        merchant_id, 
        user_id, 
        user_volume,
        ROW_NUMBER() OVER (PARTITION BY merchant_id ORDER BY user_volume DESC) AS volume_rank
    FROM merchant_user_volumes
),
merchant_total_volume AS (
    SELECT merchant_id, SUM(amount) AS total_volume
    FROM transactions
    GROUP BY merchant_id
),
top5_volume_per_merchant AS (
    SELECT merchant_id, SUM(user_volume) AS top5_volume
    FROM ranked_merchant_users
    WHERE volume_rank <= 5
    GROUP BY merchant_id
)
SELECT 
    t5.merchant_id, 
    t5.top5_volume, 
    m.total_volume AS total_merchant_volume,
    (t5.top5_volume / m.total_volume) AS top5_contribution_ratio
FROM top5_volume_per_merchant t5
INNER JOIN merchant_total_volume m ON t5.merchant_id = m.merchant_id
WHERE (t5.top5_volume / m.total_volume) > 0.60
ORDER BY top5_contribution_ratio DESC;


-- =====================================================================
-- PATTERN 9: JUST-UNDER-THRESHOLD (STRUCTURING)
-- Signature: A user with 10 or more transactions at exactly 9,999.00.
-- Expected suspects: Exactly 20.
-- =====================================================================
SELECT 
    user_id, 
    COUNT(*) AS threshold_txn_count
FROM transactions
WHERE amount = 9999.00
GROUP BY user_id
HAVING COUNT(*) >= 10
ORDER BY threshold_txn_count DESC;


-- =====================================================================
-- PATTERN 10: DORMANT-THEN-ACTIVE
-- Signature: A user who has a gap of 90+ days between two consecutive transactions, followed by 15+ transactions after the gap.
-- Expected suspects: 25-27.
-- =====================================================================
WITH transaction_gaps AS (
    SELECT 
        user_id, 
        txn_time,
        LAG(txn_time) OVER (PARTITION BY user_id ORDER BY txn_time) AS previous_txn_time
    FROM transactions
),
identified_activation_points AS (
    SELECT 
        user_id, 
        MIN(txn_time) AS activation_time
    FROM transaction_gaps
    WHERE TIMESTAMPDIFF(DAY, previous_txn_time, txn_time) >= 90
    GROUP BY user_id
)
SELECT 
    t.user_id, 
    COUNT(*) AS post_dormancy_txns
FROM transactions t
INNER JOIN identified_activation_points a ON t.user_id = a.user_id 
    AND t.txn_time >= a.activation_time
GROUP BY t.user_id
HAVING COUNT(*) >= 15
ORDER BY post_dormancy_txns DESC;


-- =====================================================================
-- PATTERN 11: VELOCITY SPIKE
-- Signature: A user whose peak monthly transaction count is at least 5x their average monthly transaction count (and peak is at least 20 transactions).
-- Expected suspects: 35-45.
-- =====================================================================
WITH user_monthly_aggregates AS (
    SELECT 
        user_id, 
        DATE_FORMAT(txn_time, '%Y-%m') AS txn_month,
        COUNT(*) AS monthly_txn_count
    FROM transactions
    GROUP BY user_id, DATE_FORMAT(txn_time, '%Y-%m')
),
user_velocity_profiles AS (
    SELECT 
        user_id,
        AVG(monthly_txn_count) AS avg_monthly_txns,
        MAX(monthly_txn_count) AS peak_monthly_txns
    FROM user_monthly_aggregates
    GROUP BY user_id
)
SELECT 
    user_id, 
    avg_monthly_txns, 
    peak_monthly_txns,
    (peak_monthly_txns / avg_monthly_txns) AS spike_factor
FROM user_velocity_profiles
WHERE peak_monthly_txns >= 20
  AND peak_monthly_txns >= (5 * avg_monthly_txns)
ORDER BY spike_factor DESC;


-- =====================================================================
-- PATTERN 12: GEOGRAPHIC IMPOSSIBILITY
-- Signature: A user_id where at least one pair of consecutive transactions occurs in different cities within 60 minutes of each other.
-- Expected suspects: Exactly 15.
-- =====================================================================
WITH consecutive_spatial_movements AS (
    SELECT 
        user_id, 
        city, 
        txn_time,
        LAG(city) OVER (PARTITION BY user_id ORDER BY txn_time) AS prev_city,
        LAG(txn_time) OVER (PARTITION BY user_id ORDER BY txn_time) AS prev_txn_time
    FROM transactions
)
SELECT 
    user_id,
    COUNT(*) AS geographic_violations
FROM consecutive_spatial_movements
WHERE prev_city IS NOT NULL 
  AND city <> prev_city
  AND TIMESTAMPDIFF(MINUTE, prev_txn_time, txn_time) <= 60
GROUP BY user_id
ORDER BY user_id;