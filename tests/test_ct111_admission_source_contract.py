"""Static regression checks for the CT111 server integration wiring.

These checks inspect source structure; they are not a server build or runtime
acceptance test.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class AdmissionSourceContractTests(unittest.TestCase):
    def test_feature_is_default_off_and_only_enabled_for_official_server(self):
        root_cmake = (ROOT / "CMakeLists.txt").read_text()
        official_cmake = (ROOT / "src/dbofficial/CMakeLists.txt").read_text()
        dedicated_cmake = (ROOT / "src/CMakeLists.txt").read_text()
        self.assertRegex(root_cmake, r'option\(POKERTH_ENABLE_CT111_ADMISSION[^\n]* OFF\)')
        self.assertRegex(official_cmake, r'if\(POKERTH_ENABLE_CT111_ADMISSION\)\s+target_compile_definitions\(pokerth_official_server PRIVATE POKERTH_ENABLE_CT111_ADMISSION\)')
        self.assertNotIn("POKERTH_ENABLE_CT111_ADMISSION", dedicated_cmake)

    def test_attempt_lifecycle_and_publication_gates_are_default_off(self):
        config = (ROOT / "src/config/configfile.cpp").read_text()
        source = (ROOT / "src/net/serverlobbythread.cpp").read_text()
        self.assertIn('ServerAdmissionAttemptLifecycleV2", CONFIG_TYPE_INT, "0"', config)
        self.assertIn('ServerAdmissionPublishLifecycleV2", CONFIG_TYPE_INT, "0"', config)
        start = source.index("if (attemptLifecycleV2) {")
        end = source.index("bool ownerReady", start)
        guarded = source[start:end]
        self.assertIn("ExerciseAttemptV2", guarded)
        self.assertIn("publishLifecycleV2", guarded)
        self.assertIn("return;", guarded)
        start = source.index("const bool publishLifecycleV2 =")
        end = source.index("const int adapterUid", start)
        publish_gate = source[start:end]
        self.assertIn("attemptLifecycleV2", publish_gate)
        self.assertIn('ServerAdmissionPublishLifecycleV2', publish_gate)
        self.assertIn('"publishable"', source)
        self.assertIn('"cancel_attempt"', source)

    def test_attempt_path_has_exact_lifecycle_ipc_and_separate_publish_gate(self):
        source = (ROOT / "src/net/serverlobbythread.cpp").read_text()
        epoch = (ROOT / "src/net/ct111admissionepoch.h").read_text()
        start = source.index("if (attemptLifecycleV2) {")
        end = source.index("bool ownerReady", start)
        attempt_path = source[start:end]
        self.assertIn("ExerciseAttemptV2", attempt_path)
        self.assertIn("publishLifecycleV2", attempt_path)
        exercise_start = source.index("void ExerciseAttemptV2(")
        exercise_end = source.index("bool RedeemAdmissionTicket(", exercise_start)
        self.assertIn("if (activated && publishLifecycle", source[exercise_start:exercise_end])
        for operation in ("activate_attempt", "close_attempt", "query_attempt"):
            self.assertIn('"' + operation + '"', epoch)
            self.assertIn('"' + operation + '"', source)
        self.assertIn("NewSessionIdentity", epoch)
        self.assertIn("ct111_lifecycle_reconcile=state_", source)
        ack_start = source.index("bool AttemptAck(")
        ack_end = source.index("void ExerciseAttemptV2(", ack_start)
        self.assertIn("tree.get<bool>(\"publishable\")", source[ack_start:ack_end])

    def test_pending_session_cannot_process_more_client_packets(self):
        source = (ROOT / "src/net/serverlobbythread.cpp").read_text()
        start = source.index("ServerLobbyThread::HandlePacket(")
        end = source.index("ServerLobbyThread::HandleNetPacketInit(", start)
        body = source[start:end]
        guard = body.index("HasPendingTicketAdmission(session->GetId())")
        activity = body.index("packet->IsClientActivity()")
        self.assertLess(guard, activity)
        self.assertIn("SessionError(session, ERR_SOCK_INVALID_STATE)", body[guard:activity])

    def test_result_is_generation_session_and_init_state_fenced(self):
        source = (ROOT / "src/net/serverlobbythread.cpp").read_text()
        start = source.index("ServerLobbyThread::HandleAdmissionResult(")
        end = source.index("#endif", start)
        body = source[start:end]
        self.assertIn("found->second.generation != result.generation", body)
        self.assertIn("m_admissionCompletionGate.Complete", body)
        self.assertIn("session != current", body)
        self.assertIn("session->GetState() != SessionData::Init", body)

    def test_ticket_moves_into_cleansing_job_before_pending_storage(self):
        source = (ROOT / "src/net/serverlobbythread.cpp").read_text()
        start = source.index("ct111admission::AdmissionJob job;", source.index("ServerLobbyThread::HandleNetPacketInitInternal"))
        end = source.index("m_admissionWorkers->Submit", start)
        body = source[start:end]
        self.assertIn("job.ticket.swap(*raw)", body)
        self.assertLess(body.index("job.ticket.swap(*raw)"), body.index("m_pendingTicketAdmissions.emplace"))
        self.assertNotRegex(body, r"std::string\s+ticket\s*=")

    def test_cancellation_capacity_is_reserved_before_admission_queueing(self):
        async_header = (ROOT / "src/net/ct111admissionasync.h").read_text()
        self.assertIn("class CancellationLane", async_header)
        self.assertIn("m_cancelLane.Reserve()", async_header)
        self.assertIn("reservation->Enqueue", async_header)
        self.assertIn("m_cancelLane.StopAndDrain()", async_header)
        self.assertIn("ct111_cancel_lane=inflight_unresolved_on_shutdown", async_header)
        self.assertIn("ct111_cancel_lane=retry_budget_exhausted", async_header)

    def test_adapter_rejects_duplicate_response_fields(self):
        source = (ROOT / "src/net/serverlobbythread.cpp").read_text()
        self.assertIn("fields.size() == tree.size()", source)

    def test_ticket_capability_is_reported_to_client_and_registered_login_is_blocked(self):
        state = (ROOT / "src/net/clientstate.cpp").read_text()
        callback = (ROOT / "src/net/clientcallback.h").read_text()
        qml = (ROOT / "src/gui/qt6-qml/cpp/serverconnectionhandler.cpp").read_text()
        widgets = (ROOT / "src/gui/qt/startwindow/startwindowimpl.cpp").read_text()
        self.assertIn("SignalNetClientLoginShow(netAnnounce.supportsadmissiontickets())", state)
        self.assertIn("SignalNetClientLoginShow(bool admissionTicketsRequired)", callback)
        qml_start = qml.index("void ServerConnectionHandler::onNetClientLoginShow(bool admissionTicketsRequired)")
        qml_end = qml.index("QString ServerConnectionHandler::networkErrorMessage", qml_start)
        qml_login = qml[qml_start:qml_end]
        self.assertIn("admissionTicketsRequired && !m_pendingIsGuest", qml_login)
        self.assertIn("Registered sign-in is unavailable", qml_login)
        self.assertIn("m_pendingPassword.clear()", qml_login)
        self.assertIn("emit connectionFailed(message)", qml_login)
        self.assertNotIn("handleLoginDialog()", qml_login[:qml_login.index("return;")])
        self.assertIn("Registered sign-in is unavailable on this server with this client.", widgets)
        self.assertIn("myInternetGameLoginDialog->checkBox_guest->setChecked(true)", widgets)
        self.assertIn("myInternetGameLoginDialog->groupBox_reguser->setEnabled(false)", widgets)

    def test_shutdown_joins_workers_before_clearing_sessions(self):
        source = (ROOT / "src/net/serverlobbythread.cpp").read_text()
        start = source.index("ServerLobbyThread::Main()")
        end = source.index("ServerLobbyThread::RegisterTimers()", start)
        body = source[start:end]
        self.assertLess(body.index("StopAdmissionWorkers()"), body.index("m_sessionManager.Clear()"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
