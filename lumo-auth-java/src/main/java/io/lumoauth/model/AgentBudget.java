package io.lumoauth.model;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.Map;

/**
 * The budget of an agent, as UserInfo ({@code budget_policy}) and the usage report return it: the limits
 * that are set, the usage in the current UTC hour, day and month, and the server's verdict.
 *
 * <p>A limit that is not set is null (no limit). The usage counters are 0 when the server did not send
 * them. Tokens and cost count only reported usage ({@code agent.reportUsage(...)}). {@link #raw()} holds
 * the whole object, also for a budget inside UserInfo.
 *
 * @param maxTokensPerDay    the daily token limit; 0 when none. A value beyond the {@code int} range reads
 *                           as {@link Integer#MAX_VALUE} (the exact value is in {@link #raw()})
 * @param tokensUsedToday    tokens reported today; beyond the {@code int} range it reads as
 *                           {@link Integer#MAX_VALUE}
 * @param reportedExhausted  the server's own verdict ({@code exhausted}): true when any limit (calls,
 *                           tokens or cost, per hour, day or month) is reached; null when the server did
 *                           not report it
 * @param maxApiCallsPerHour {@code max_api_calls_per_hour}
 * @param maxApiCallsPerDay  {@code max_api_calls_per_day}
 * @param maxTokensPerHour   {@code max_tokens_per_hour}
 * @param maxCostPerDayUsd   {@code max_cost_per_day_usd}
 * @param maxCostPerMonthUsd {@code max_cost_per_month_usd}
 * @param hardLimitUsd       {@code hard_limit}: a daily cost limit in USD, like {@code maxCostPerDayUsd};
 *                           the lower of the two applies
 * @param apiCallsThisHour   {@code api_calls_this_hour}
 * @param apiCallsToday      {@code api_calls_today}
 * @param tokensUsedThisHour {@code tokens_used_this_hour}
 * @param costTodayUsd       {@code cost_today_usd}
 * @param costThisMonthUsd   {@code cost_this_month_usd}
 * @param maxSteps           {@code max_steps}: a setting that LumoAuth stores but does not enforce, for your
 *                           agent to apply; null when unset or not a whole number
 * @param timeoutSeconds     {@code timeout_seconds}: like {@code maxSteps}
 */
public record AgentBudget(
    @JsonProperty("max_tokens_per_day") int maxTokensPerDay,
    @JsonProperty("tokens_used_today") int tokensUsedToday,
    @JsonProperty("exhausted") Boolean reportedExhausted,
    @JsonProperty("max_api_calls_per_hour") Long maxApiCallsPerHour,
    @JsonProperty("max_api_calls_per_day") Long maxApiCallsPerDay,
    @JsonProperty("max_tokens_per_hour") Long maxTokensPerHour,
    @JsonProperty("max_cost_per_day_usd") Double maxCostPerDayUsd,
    @JsonProperty("max_cost_per_month_usd") Double maxCostPerMonthUsd,
    @JsonProperty("hard_limit") Double hardLimitUsd,
    @JsonProperty("api_calls_this_hour") long apiCallsThisHour,
    @JsonProperty("api_calls_today") long apiCallsToday,
    @JsonProperty("tokens_used_this_hour") long tokensUsedThisHour,
    @JsonProperty("cost_today_usd") double costTodayUsd,
    @JsonProperty("cost_this_month_usd") double costThisMonthUsd,
    @JsonProperty("max_steps") Integer maxSteps,
    @JsonProperty("timeout_seconds") Integer timeoutSeconds,
    Map<String, Object> raw
) implements RawPayload<AgentBudget> {

    /** The empty policy: no limit, never exhausted. */
    public static final AgentBudget NONE = new AgentBudget(0, 0, null, null);

    public AgentBudget {
        raw = Models.map(raw);
    }

    /** A budget with the daily token limit and usage only, as the SDK modelled it before. */
    public AgentBudget(int maxTokensPerDay, int tokensUsedToday, Boolean reportedExhausted, Map<String, Object> raw) {
        this(maxTokensPerDay, tokensUsedToday, reportedExhausted, null, null, null, null, null, null, 0, 0, 0, 0.0, 0.0,
            null, null, raw);
    }

    /** A budget with the daily token limit and usage only. */
    public AgentBudget(int maxTokensPerDay, int tokensUsedToday, Map<String, Object> raw) {
        this(maxTokensPerDay, tokensUsedToday, null, raw);
    }

    /**
     * Reads the object that the server sent. Every member is read leniently (a number may also come as a
     * numeric string, a value of another type reads as unset), so one odd stored value never makes UserInfo
     * unreadable, and the whole object is kept as {@link #raw()}.
     */
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    public static AgentBudget fromJson(Map<String, Object> json) {
        Map<String, Object> in = json == null ? Map.of() : json;
        Object exhausted = in.get("exhausted");
        return new AgentBudget(
            clampToInt(count(in.get("max_tokens_per_day"))),
            clampToInt(count(in.get("tokens_used_today"))),
            exhausted instanceof Boolean b ? b : null,
            positiveCount(in.get("max_api_calls_per_hour")),
            positiveCount(in.get("max_api_calls_per_day")),
            positiveCount(in.get("max_tokens_per_hour")),
            positiveAmount(in.get("max_cost_per_day_usd")),
            positiveAmount(in.get("max_cost_per_month_usd")),
            positiveAmount(in.get("hard_limit")),
            orZero(count(in.get("api_calls_this_hour"))),
            orZero(count(in.get("api_calls_today"))),
            orZero(count(in.get("tokens_used_this_hour"))),
            orZero(amount(in.get("cost_today_usd"))),
            orZero(amount(in.get("cost_this_month_usd"))),
            wholeSetting(in.get("max_steps")),
            wholeSetting(in.get("timeout_seconds")),
            in);
    }

    @Override
    public AgentBudget withRaw(Map<String, Object> newRaw) {
        return new AgentBudget(maxTokensPerDay, tokensUsedToday, reportedExhausted, maxApiCallsPerHour, maxApiCallsPerDay,
            maxTokensPerHour, maxCostPerDayUsd, maxCostPerMonthUsd, hardLimitUsd, apiCallsThisHour, apiCallsToday,
            tokensUsedThisHour, costTodayUsd, costThisMonthUsd, maxSteps, timeoutSeconds, newRaw);
    }

    /**
     * Whether the agent's budget is spent, so that the next metered call would get 429. Uses the server's
     * verdict when reported (any limit, any window). Otherwise it compares every limit that is set with
     * the usage of its window, as the server does; a policy without limits is never exhausted.
     */
    public boolean exhausted() {
        if (reportedExhausted != null) {
            return reportedExhausted;
        }
        return reached(maxApiCallsPerHour, apiCallsThisHour)
            || reached(maxApiCallsPerDay, apiCallsToday)
            || reached(maxTokensPerHour, tokensUsedThisHour)
            || (maxTokensPerDay > 0 && tokensUsedToday >= maxTokensPerDay)
            || reached(maxCostPerDayUsd, costTodayUsd)
            || reached(maxCostPerMonthUsd, costThisMonthUsd)
            || reached(hardLimitUsd, costTodayUsd);
    }

    private static boolean reached(Number limit, double used) {
        return limit != null && limit.doubleValue() > 0 && used >= limit.doubleValue();
    }

    private static BigDecimal number(Object value) {
        try {
            if (value instanceof Number n) {
                return new BigDecimal(n.toString());
            }
            if (value instanceof String s && !s.isBlank()) {
                return new BigDecimal(s.strip());
            }
        } catch (NumberFormatException e) {
            return null;
        }
        return null;
    }

    private static Long count(Object value) {
        BigDecimal n = number(value);
        if (n == null || n.signum() < 0) {
            return null;
        }
        // The server reports counts and count limits as whole numbers; round a fraction up, as it does.
        BigDecimal whole = n.setScale(0, RoundingMode.CEILING);
        return whole.compareTo(BigDecimal.valueOf(Long.MAX_VALUE)) > 0 ? Long.MAX_VALUE : whole.longValue();
    }

    private static Long positiveCount(Object value) {
        Long n = count(value);
        return n == null || n == 0 ? null : n;
    }

    private static Double amount(Object value) {
        BigDecimal n = number(value);
        return n == null || n.signum() < 0 ? null : n.doubleValue();
    }

    private static Double positiveAmount(Object value) {
        Double n = amount(value);
        return n == null || n == 0 ? null : n;
    }

    private static Integer wholeSetting(Object value) {
        BigDecimal n = number(value);
        if (n == null || n.signum() <= 0 || n.compareTo(BigDecimal.valueOf(Integer.MAX_VALUE)) > 0) {
            return null;
        }
        int whole = n.intValue();
        return whole > 0 ? whole : null;
    }

    private static int clampToInt(Long value) {
        return value == null ? 0 : (int) Math.min(value, Integer.MAX_VALUE);
    }

    private static long orZero(Long value) {
        return value == null ? 0 : value;
    }

    private static double orZero(Double value) {
        return value == null ? 0.0 : value;
    }
}
