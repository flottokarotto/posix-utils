--  SPARKTLS.RBG: the two-level DRBG tree behind every random byte. Driven
--  with a scripted source so the reseed, mutual-exclusion and failure paths
--  run deterministically.
with Ada.Text_IO;   use Ada.Text_IO;
with Ada.Command_Line;
with Interfaces;    use Interfaces;
with SPARKNaCl;     use SPARKNaCl;
with SPARKTLS;      use SPARKTLS;
with SPARKTLS.RBG;
with SPARKTLS.RBG.Testing;

procedure Test_RBG is
   use SPARKTLS.RBG;
   Total, Pass, Fail : Natural := 0;
   procedure Check (Name : String; OK : Boolean) is
   begin
      Total := Total + 1;
      if OK then Pass := Pass + 1; Put_Line ("  PASS: " & Name);
      else Fail := Fail + 1; Put_Line ("  FAIL: " & Name); end if;
   end Check;

   --  Scripted entropy source: Calls counts requests; fails from Fail_After on.
   Calls      : Natural := 0;
   Fail_After : Natural := Natural'Last;
   procedure Source (Output : out Byte_Seq; OK : out Boolean) is
   begin
      Calls := Calls + 1;
      for I in Output'Range loop
         Output (I) := Byte ((Natural (I) * 7 + Calls * 13) mod 251 + 1);
      end loop;
      OK := Calls < Fail_After;
      if not OK then
         Output := (others => 0);
      end if;
   end Source;

   Failures : Natural := 0;
   procedure On_Failure is
   begin
      Failures := Failures + 1;
   end On_Failure;

   function All_Zero (B : Byte_Seq) return Boolean is (for all I in B'Range => B (I) = 0);

   OK, Draw_OK, Draw_OK2 : Boolean;
   A, B : Byte_Seq (0 .. 31);
begin
   Put_Line ("--- SPARKTLS.RBG ---");
   Shutdown;
   Random (A, Draw_OK);
   Check ("uninstantiated -> Random gives zeros and OK=False", not Draw_OK and All_Zero (A));
   Check ("status Uninstantiated", Status = Uninstantiated);

   --  Short serving interval so its reseed from the core runs.
   Testing.Init_From (Source'Unrestricted_Access, OK, On_Failure'Unrestricted_Access, Reseed_Requests => 3);
   Check ("Init OK", OK);
   Check ("status Ready", Status = Ready);
   Check ("one source call at instantiation", Calls = 1);
   Random (A, Draw_OK); Random (B, Draw_OK2);
   Check ("output is not zero", Draw_OK and Draw_OK2 and not All_Zero (A) and not All_Zero (B));
   Check ("consecutive requests differ", A /= B);
   Check ("no reseed yet (2 of 3 requests)", Reseeds = 0 and Calls = 1);
   Random (A, Draw_OK);               --  3rd request: still within the interval
   Random (B, Draw_OK2);              --  4th: serving reseed due first
   Check ("serving reseed after the interval, from the core not the source",
          Draw_OK and Draw_OK2 and Reseeds = 1 and Calls = 1);
   Check ("output continues after reseed", not All_Zero (B));
   Testing.Init_From (Source'Unrestricted_Access, OK);
   Check ("Init while Ready is a no-op", OK and Calls = 1);

   --  Reseed on request: fresh source output into the core.
   Reseed (OK);
   Random (A, Draw_OK);
   Check ("Reseed draws the source once and reseeds the tree",
          OK and Draw_OK and Calls = 2 and Reseeds = 2 and not All_Zero (A));

   --  Large request spans several DRBG requests.
   declare
      Big : Byte_Seq (0 .. 200_000);
   begin
      Random (Big, Draw_OK);
      Check ("200 KB request served",
             Draw_OK and not All_Zero (Big (0 .. 31)) and not All_Zero (Big (199_970 .. 200_000)));
   end;

   --  The core at its own limit: the next serving reseed hands the core
   --  reseed to the drawing task. Core interval 2: its instantiation of the
   --  serving DRBG is request 1, the first serving reseed request 2.
   Shutdown;
   Calls := 0;
   Testing.Init_From (Source'Unrestricted_Access, OK, On_Failure'Unrestricted_Access,
                      Reseed_Requests => 1, Core_Requests => 2);
   Random (A, Draw_OK);               --  serving request 1
   Random (A, Draw_OK2);              --  serving reseed from the core (its request 2)
   Check ("core serves within its limit", OK and Draw_OK and Draw_OK2 and Reseeds = 1 and Calls = 1);
   Random (B, Draw_OK);               --  core past its limit: reseed from the source
   Check ("core reseeded from the source at its limit",
          Draw_OK and Reseeds = 2 and Calls = 2 and not All_Zero (B) and A /= B);

   --  The source dies: the next core reseed latches the generator.
   Fail_After := Calls + 1;
   for I in 1 .. 8 loop
      Random (A, Draw_OK);
   end loop;
   Check ("latched into Error", Status = Error);
   Check ("zeros once latched", not Draw_OK and All_Zero (A));
   Check ("On_Failure called exactly once", Failures = 1);
   Random (A, Draw_OK);
   Check ("still zeros, still one notice", not Draw_OK and All_Zero (A) and Failures = 1);
   Reseed (OK);
   Check ("Reseed refused while in Error", not OK and Status = Error);

   --  Init brings it back.
   Fail_After := Natural'Last;
   Testing.Init_From (Source'Unrestricted_Access, OK, On_Failure'Unrestricted_Access);
   Random (A, Draw_OK);
   Check ("re-Init after Error is a fresh instantiation", OK and Draw_OK and Status = Ready);
   Shutdown;
   Check ("Shutdown returns to Uninstantiated", Status = Uninstantiated);
   Testing.Init_From (Source'Unrestricted_Access, OK, On_Failure'Unrestricted_Access);
   Random (A, Draw_OK);
   Check ("re-Init returns to service", OK and Draw_OK and Status = Ready and not All_Zero (A));

   --  A failing source on Reseed latches the generator, like any failure.
   Fail_After := Calls + 1;
   Reseed (OK);
   Random (A, Draw_OK);
   Check ("Reseed from a dead source -> Error, zeros, one more notice",
          not OK and not Draw_OK and Status = Error and All_Zero (A) and Failures = 2);
   Fail_After := Natural'Last;

   --  The entropy source's start-up test is part of Init (SP 800-90C 8.1.1).
   Shutdown;
   Testing.Init_From (Source'Unrestricted_Access, OK, Start_Fails => True);
   Random (A, Draw_OK);
   Check ("failing source start-up test -> Init fails, Error, zeros",
          not OK and not Draw_OK and Status = Error and All_Zero (A));
   Testing.Init_From (Source'Unrestricted_Access, OK);
   Check ("Init again re-runs the start-up tests and recovers", OK and Status = Ready);

   --  Round 3 hardening checks:
   --  1. Multi-chunk Random (Output, OK) aborts and zeros the ENTIRE buffer
   --     (including earlier chunks already filled) when a later chunk triggers
   --     a failing core reseed.
   Shutdown;
   Calls := 0;
   Fail_After := Natural'Last;
   Testing.Init_From
     (Source'Unrestricted_Access, OK, On_Failure'Unrestricted_Access,
      Reseed_Requests => 1, Core_Requests => 2);
   Check ("multi-chunk test init OK", OK);
   Fail_After := Calls + 1;
   declare
      Big    : Byte_Seq (0 .. 199_999) := (others => 16#CC#);
      Big_OK : Boolean := True;
   begin
      Random (Big, Big_OK);
      Check ("multi-chunk Random failure reports OK = False", not Big_OK);
      Check ("multi-chunk Random failure zeroes entire output buffer", All_Zero (Big));
      Check ("multi-chunk failure latches Error", Status = Error);
   end;
   Fail_After := Natural'Last;

   --  2. Explicit Random (Output, OK) returns OK = True when Ready, OK = False
   --     and all-zero output when Uninstantiated.
   Shutdown;
   declare
      Out_Buf : Byte_Seq (0 .. 31) := (others => 16#AA#);
      D_OK    : Boolean := True;
   begin
      Random (Out_Buf, D_OK);
      Check ("Random(Out, OK) while Uninstantiated -> OK=False, zeros",
             not D_OK and then All_Zero (Out_Buf));
   end;

   --  3. FIPS mode escalation rejected if already running in Non_FIPS.
   Init (OK => OK, Mode => Non_FIPS);
   Check ("Non_FIPS init succeeds", OK and then Status = Ready);
   declare
      Esc_OK : Boolean := True;
   begin
      Init (OK => Esc_OK, Mode => FIPS);
      Check ("Init(FIPS) while Ready in Non_FIPS is refused", not Esc_OK);
   end;

   --  4. RBG-R6-H1 / RBG-M1: Seeding mutual exclusion + epoch ownership.
   --     While a seeder holds S.Seeding (inside Source), a concurrent Shutdown
   --     must NOT allow a second Init to race into the entropy source, and the
   --     superseded seeder finishing must release its own lock without
   --     clobbering post-Shutdown state into Error.
   declare
      Second_Init_Refused : Boolean := False;

      procedure Source_Mid_Shutdown_OK (Output : out Byte_Seq; OK : out Boolean) is
         Nested_OK : Boolean := True;
      begin
         Shutdown;
         --  Another Init while this seeder still owns S.Seeding MUST be refused
         Testing.Init_From (Source'Unrestricted_Access, Nested_OK);
         Second_Init_Refused := not Nested_OK;
         for I in Output'Range loop
            Output (I) := Byte ((Natural (I - Output'First) + 16#5A#) mod 256);
         end loop;
         OK := True;
      end Source_Mid_Shutdown_OK;

      procedure Source_Mid_Shutdown_Fail (Output : out Byte_Seq; OK : out Boolean) is
      begin
         Shutdown;
         Output := (others => 0);
         OK := False;
      end Source_Mid_Shutdown_Fail;

      M1_OK : Boolean := True;
      Out_B : Byte_Seq (0 .. 31) := (others => 0);
   begin
      Shutdown;
      Testing.Init_From (Source_Mid_Shutdown_OK'Unrestricted_Access, M1_OK);
      Check ("RBG-R6-H1: second Init refused while first seeder owns Seeding across Shutdown",
             Second_Init_Refused);
      Check ("RBG-M1: superseded Start_Up (valid seed) returns False and leaves Uninstantiated (not Error)",
             not M1_OK and then Status = Uninstantiated);

      Testing.Init_From (Source_Mid_Shutdown_Fail'Unrestricted_Access, M1_OK);
      Check ("RBG-M1: superseded Start_Up (failed seed) returns False and leaves Uninstantiated (not Error)",
             not M1_OK and then Status = Uninstantiated);

      --  A fresh Init after Shutdown (which also exercised SPARKEntropy.Sanitize)
      --  must succeed cleanly and serve non-zero bytes.
      Testing.Init_From (Source'Unrestricted_Access, M1_OK);
      Random (Out_B, M1_OK);
      Check ("RBG-M1/ENT-M2: fresh Init + Random succeeds after Shutdown sanitization",
             M1_OK and then Status = Ready and then not All_Zero (Out_B));
   end;

   --  5. Permanent FIPS conditional-test failure cannot be cleared by Shutdown
   --     (must run LAST in process since Module=Failed is permanent).
   Conditional_Test_Failed;
   Check ("Conditional_Test_Failed latches Error", Status = Error);
   Shutdown;
   Check ("Shutdown preserves Error after permanent Conditional_Test_Failed",
          Status = Error);
   declare
      Rec_OK : Boolean := True;
      Out_B  : Byte_Seq (0 .. 31) := (others => 16#BB#);
   begin
      Testing.Init_From (Source'Unrestricted_Access, Rec_OK);
      Check ("re-Init refused after permanent Conditional_Test_Failed",
             not Rec_OK and then Status = Error);
      Random (Out_B, Rec_OK);
      Check ("Random after permanent failure -> OK=False, zeros",
             not Rec_OK and then All_Zero (Out_B));
   end;

   New_Line;
   Put_Line ("=== RBG:" & Natural'Image (Pass) & " /" & Natural'Image (Total) & " passed,"
             & Natural'Image (Fail) & " failed ===");
   if Fail > 0 then
      Ada.Command_Line.Set_Exit_Status (1);
   end if;
end Test_RBG;
