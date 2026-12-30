import Lemmarium

open Lemmarium.Unbond0x02.JsonExport
open Lemmarium.Economics.JsonExport
open Lemmarium.GoalSettlement.JsonExport
open Lemmarium.BondSeats.JsonExport
open Lemmarium.PatchDag.JsonExport
open Lemmarium.BftSafety.JsonExport

private def writeOut (path : System.FilePath) (content : String) : IO Unit := do
  if let some parent := path.parent then
    IO.FS.createDirAll parent
  IO.FS.writeFile path content
  IO.println s!"OK: wrote {content.utf8ByteSize} bytes to {path}"

def main (args : List String) : IO Unit := do
  let outDir : System.FilePath :=
    match args with
    | d :: _ => d
    | []     => "vectors"
  match renderVectorsJson with
  | .error msg =>
    IO.eprintln s!"ERROR (Unbond0x02): {msg}"
    IO.Process.exit 1
  | .ok json1 =>
    writeOut (outDir / "pilot_1a_unbond_0x02.json") json1
    writeOut (outDir / "core_2_economics.json") renderEconomicsVectorsJson
    writeOut (outDir / "core_3_goal_settlement.json") renderGoalSettlementVectorsJson
    writeOut (outDir / "core_4_bond_seats.json") renderBondSeatsVectorsJson
    writeOut (outDir / "core_5_patch_dag.json") renderPatchDagVectorsJson
    writeOut (outDir / "core_6_bft_safety.json") renderBftSafetyVectorsJson
