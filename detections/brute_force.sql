SELECT
    ip_address,
    SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END) AS failed_attempts,
    COUNT(DISTINCT CASE WHEN status = 'FAILED' THEN email END) AS targeted_accounts,
    SUM(CASE WHEN status = 'SUCCESS' THEN 1 ELSE 0 END) AS compromised_logins
FROM auth_logs
GROUP BY ip_address
HAVING SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END) >= 3
   AND COUNT(DISTINCT CASE WHEN status = 'FAILED' THEN email END) >= 2
ORDER BY compromised_logins DESC, failed_attempts DESC, ip_address ASC;
