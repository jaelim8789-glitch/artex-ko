package server

import (
	"log"
	"time"
)

// staleTaskAge is how long a finished task may stay un-archived. Restarting the
// server reloads every task row, and a reloaded "done" task with leftover intent
// state was measured to re-drive itself on a premium model for over an hour.
// 24h is safe: it can only archive tasks whose status is already terminal.
const staleTaskAge = 24 * time.Hour

// archiveStaleTasksOnBoot is best-effort: a failure here must never block startup.
func (s *Server) archiveStaleTasksOnBoot() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	n, err := s.m.pg.ArchiveStaleTasks(staleTaskAge)
	if err != nil {
		log.Printf("[archive] 오래된 태스크 정리 실패: %v", err)
		return
	}
	if n > 0 {
		log.Printf("[archive] 종료 후 %s 지난 태스크 %d개 아카이브", staleTaskAge, n)
	}
}
