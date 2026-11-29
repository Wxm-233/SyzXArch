set (AnalyzerSourceCodes
	Common.h
	Common.cc
	OpaquePtrCompat.h
	Analyzer.h
	Analyzer.cc
	CallGraph.h
	CallGraph.cc
	TypeInitializer.cc
	TypeInitializer.h
	Distance.cc
	Distance.h
	Constraint.cc
	Constraint.h
	)

file(COPY configs/ DESTINATION configs)
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -std=c++17 -fno-rtti -fPIC")
set(CMAKE_MACOSX_RPATH 0)

# Build libraries.
add_library (AnalyzerObj OBJECT ${AnalyzerSourceCodes} )
add_library (Analyzer SHARED $<TARGET_OBJECTS:AnalyzerObj>)
add_library (AnalyzerStatic STATIC $<TARGET_OBJECTS:AnalyzerObj>)

# Build executable.
set (EXECUTABLE_OUTPUT_PATH ${ANALYZER_BINARY_DIR})
link_directories (${ANALYZER_BINARY_DIR}/lib)
add_executable(target_analyzer ${AnalyzerSourceCodes})

if(LLVM_LINK_LLVM_DYLIB)
	set(SYZDIRECT_LLVM_LIBS LLVM)
else()
	llvm_map_components_to_libnames(SYZDIRECT_LLVM_LIBS
		asmparser
		support
		core
		analysis
		irreader
	)
endif()

target_link_libraries(target_analyzer
	${SYZDIRECT_LLVM_LIBS}
	AnalyzerStatic
	)
