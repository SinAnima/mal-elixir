%Doctor.Config{
  ignore_modules: [],
  ignore_paths: [],
  # Every public function in a module must have @doc. Doctor reports 0%
  # overall coverage when the library has no public functions, so the
  # aggregate threshold stays at 0 until that metric is meaningful.
  min_module_doc_coverage: 100,
  min_module_spec_coverage: 0,
  min_overall_doc_coverage: 0,
  min_overall_moduledoc_coverage: 100,
  min_overall_spec_coverage: 0,
  exception_moduledoc_required: true,
  raise: false,
  reporter: Doctor.Reporters.Full,
  struct_type_spec_required: true,
  umbrella: false
}
