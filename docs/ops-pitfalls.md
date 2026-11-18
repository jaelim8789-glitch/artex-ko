# ARTEX 운영 함정 — 우리가 실측으로 찾은 것 (2026-11-18)

공식 문서·GitHub 이슈에 없는 것만 모았다. 모두 실제 사고/측정에서 나온 내용이다.

## 1. `tool_http_probe_enabled` 는 기본 OFF 이고 API 로 켤 수 없었다
- `http_probe`/`port_scan` 은 운영자가 켜야 노출되는 브리지 도구다.
- 그런데 `PUT /api/settings` 에 처리 코드가 없어 **GET 에는 보이지만 PUT 으로는 안 바뀐다**.
- 당시 `web_attack_enabled=true` 인데도 `http_probe` 가 없어서 모델이 그 도구를 볼 수 없었다.
- 조치: `server.go` 에 PortScanEnabled/HTTPProbeEnabled/Timeout/Insecure 처리 추가 (커밋 4c603ca).
- 확인 명령:
  ```
  docker exec artex-pg psql -U artex -d artex -c "SELECT key,value FROM settings WHERE key LIKE 'tool_%'"
  ```

## 2. 워커는 정찰에서 멈추는 경향이 있다
- 실측(#289): 40초에 `tool_use` 27건이 **전부** `traffic_search`/`traffic_get`/`list_assets` 였고
  공격 도구 호출은 **0건**.
- 원인: 이미 녹화된 트래픽을 재조회하는 게 가장 쉬운 행동이라 반복된다.
- 조치: 플래너 프롬프트에 "정찰 반복 금지" 규칙(코드 소유, 커밋 4c603ca).
  같은 자산의 순수 조회 의도는 1회만, 이후는 실제 payload 전송을 지목.

## 3. `go test ./server/` 는 실 DB 를 오염시킨다 — 엔진이 정지한다
- 실행할 때마다 `llm_profiles` 에 테스트 프로필(t-pool-*, lock-order-*, bulk-list-*)을 만들고
  **`deepseek-flash` 의 `is_default` 를 꺼버린다**.
- 결과: `[engine] no LLM provider configured — engine idle` → 모든 태스크가 `created` 에서 멈춤.
- 증상: 태스크가 안 움직이고 `llm_usage` 호출 0건.
- 복구:
  ```
  UPDATE llm_profiles SET is_default=true WHERE id=38;
  DELETE FROM llm_profiles WHERE name LIKE 't-%' AND id<>38;
  ```
- 안전한 테스트: `go test ./agent/ ./db/ ./report/ ./detect/ ./intercept/ -count=1`

## 4. 오래된 태스크가 서버 재시작 때 부활한다
- 재시작 로그 `[manager] reloaded 77 task(s) from PG` — `done` 상태여도 진행 중 루프가 다시 붙는다.
- 실측: 11-15 에 만든 #175/#183 이 며칠 뒤 재개되어 **deepseek-v4-pro 로 1시간 14분** 돌며 $10.54.
- 조치: 실행 전 확인 필수
  ```
  SELECT id, status, timeout_seconds FROM tasks
   WHERE archived_at IS NULL AND status NOT IN ('done','failed','timeout');
  ```
  오래된 것은 `UPDATE tasks SET archived_at=now() WHERE ...` 로 아카이브.

## 5. LLM 프로필 선택은 `is_default` 우선이다
- `db.PoolProfiles()` 정렬: `ORDER BY is_default DESC, priority DESC`.
- `pool_exclude=true` 는 제외이지만, **`is_default` 가 꺼져 있으면 프로바이더가 아예 안 생긴다**.
- 비싼 모델을 확실히 막으려면 키까지 비울 것(우리는 pro 키를 삭제했다).

## 6. LLM 풀에 로컬 모델(ollama)을 넣으면 태스크가 멈춘다
- 실측: `telemon-v1:latest` 가 풀 2번째로 들어가자 planner 가 응답 없이 대기, 15분간 정지.
- 조치: 안 쓰는 프로필은 `pool_exclude=true`.

## 7. 프롬프트 크기 상한은 "비용"이 아니라 "폭발 방지"다
- 상한을 넣어 요약 1,200자 기준 101,907 → 15,209 rune(-85%) 확인.
- 그러나 **실제 대화에서의 효과는 2.3%** 였다. 이유: 최근 도구 결과가 전체의 61%를 차지해 보존되기 때문.
- 상한은 긴 태스크의 폭발 방지용으로 유효, 단기 태스크 절감은 기대하지 말 것.

## 8. 워커는 python 자작 스크립트를 압도적으로 선호한다
- 실측(#287): python 56회 vs jQuery 전용 도구 1회, http_probe/auth_session/sourcemap_hunt 0회.
- 원인: 도구보다 "스크립트 작성 → 실행"이 모델에게 자연스럽다.
- 조치: 도구 설명에 "언제 쓰는가" 1줄 + 상황→도구 매핑 표(worker 300자, planner 108자).

## 9. 태스크 예산은 반드시 명시하라
- 기본값이 0(=무제한)이었다. 실측: 태스크 2개가 1시간 30분에 입력 44M 토큰.
- 지금 기본: `timeout_seconds=1800`, `no_result_seconds=600`(30분/10분).
- 무제한은 `task_allow_unbounded=true` 를 켜야만 허용된다.

## 10. 잔액 소진(402)은 재시도로 풀리지 않는다
- 상류는 failover 만 시도하고 계속 재시도한다. 우리는 402 를 감지하면 태스크를 중단한다
  (`stop_reason=quota_exhausted`, 커밋 dbb1015).

## 측정 명령 모음
```powershell
# 태스크별 토큰
docker exec artex-pg psql -U artex -d artex -c "SELECT task_id, worker, count(*) calls,
  sum(input_tokens) in_tok, sum(cache_read) cache FROM llm_usage
  WHERE ts > now() - interval '3 hours' GROUP BY 1,2 ORDER BY in_tok DESC NULLS LAST"

# 도구 사용 분포
docker exec artex-pg psql -U artex -d artex -c "SELECT (regexp_matches(summary,
  '(http_probe|auth_session|sourcemap_hunt|jwt_attack|credential_extract|deepseek_search|python|curl)'))[1] n,
  count(*) FROM activity WHERE kind='tool_use' GROUP BY n ORDER BY 2 DESC"

# 프로바이더 상태
docker exec artex-pg psql -U artex -d artex -c "SELECT count(*) FROM llm_profiles
  WHERE is_default AND COALESCE(api_key,'')<>''"   -- 반드시 1
```
